import Image from "next/image";
import Link from "next/link";

export default function Home() {
  return (
    <main className="landing">
      <section className="landing-hero" aria-labelledby="landing-title">
        <div className="landing-scene" aria-hidden="true">
          <Image src="/images/lighthouse.webp" alt="" fill preload unoptimized />
        </div>
        <div className="public-frame landing-layout">
          <div className="landing-copy">
            <p className="public-kicker">Local static analysis</p>
            <h1 id="landing-title">TraceWard</h1>
            <p className="landing-tagline">Trace the risk. Secure the code.</p>
            <p className="landing-description">
              Follow untrusted input to SQL queries and Python file reads. See the source lines
              behind each finding.
            </p>
            <div className="landing-actions">
              <Link href="/workspace" className="entry-primary">
                Open workspace <span aria-hidden="true">↗</span>
              </Link>
              <Link href="/methodology" className="landing-secondary">
                Explore coverage
              </Link>
            </div>
          </div>
          <figure className="hero-trace" aria-label="Illustrative Java source-to-sink trace">
            <figcaption>
              <span>Trace notebook</span>
              <span>Example · CWE-89</span>
            </figcaption>
            <div className="hero-trace-body">
              <ol className="hero-path">
                <li data-stage="source">
                  <span className="hero-stage">Source · untrusted input</span>
                  <code>request.getParameter(…)</code>
                </li>
                <li data-stage="flow">
                  <span className="hero-stage">Propagation · string assembly</span>
                  <code>String query = …</code>
                </li>
                <li data-stage="sink">
                  <span className="hero-stage">Sink · database call</span>
                  <code>statement.executeQuery(…)</code>
                </li>
              </ol>
            </div>
            <div className="hero-trace-footer">
              <span>Illustrative evidence path</span>
              <span>Review candidate</span>
            </div>
          </figure>
          <div className="landing-baseline">
            <p>
              <span /> Experimental coverage · CWE-89 · Python CWE-22
            </p>
            <p>Source is processed in memory and never executed.</p>
          </div>
        </div>
      </section>

      <section className="public-frame landing-evidence" aria-labelledby="evidence-title">
        <div>
          <p className="public-kicker">Source-to-sink evidence</p>
          <h2 id="evidence-title">See where untrusted input flows.</h2>
          <p className="landing-description">
            Scan Java, Python, JavaScript, or TypeScript. Select a finding to jump from a supported
            database call or Python file read back through the input and the lines that carried it
            there.
          </p>
          <Link href="/workspace" className="landing-secondary">
            Try an example in the workspace <span aria-hidden="true">↗</span>
          </Link>
        </div>
        <div className="landing-coverage">
          <p className="public-kicker">Current language coverage</p>
          <ul className="landing-trace" aria-label="Supported languages">
            <li>
              <span>Java</span>
              <code>Servlet → JDBC</code>
            </li>
            <li>
              <span>Python</span>
              <code>Console / Flask → SQLite; Flask → file read</code>
            </li>
            <li>
              <span>JavaScript</span>
              <code>Node.js → SQLite</code>
            </li>
            <li>
              <span>TypeScript</span>
              <code>Node.js → SQLite</code>
            </li>
          </ul>
          <p className="coverage-note">Experimental rules · Partial coverage</p>
        </div>
      </section>
    </main>
  );
}
