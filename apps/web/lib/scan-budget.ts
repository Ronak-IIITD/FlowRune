import { createHash } from "node:crypto";

const windowMs = 60_000;
const sessionLimit = 30;
const processLimit = 120;

// Each instance belongs to one web process. Never keep a cookie or submitted code.
export class ScanBudget {
  private active = new Set<string>();
  private starts: { id: string; expires: number }[] = [];

  constructor(private readonly now = () => performance.now()) {}

  acquire(session: string) {
    const id = createHash("sha256").update(session).digest("hex");
    const now = this.now();
    this.starts = this.starts.filter((entry) => entry.expires > now);
    const own = this.starts.filter((entry) => entry.id === id);
    const until = Math.max(
      own.length >= sessionLimit ? own[0].expires : 0,
      this.starts.length >= processLimit ? this.starts[0].expires : 0,
    );
    if (until > now) return { retry: Math.ceil((until - now) / 1000) };
    if (this.active.has(id) || this.active.size >= 2) return { retry: 1 };

    this.active.add(id);
    this.starts.push({ id, expires: now + windowMs });
    let released = false;
    return {
      release: () => {
        if (!released) this.active.delete(id);
        released = true;
      },
    };
  }
}
