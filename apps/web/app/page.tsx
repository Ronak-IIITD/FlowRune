import Research from "@/components/Research";
import "./release.css";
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
            <p className="public-kicker">Local static analysis · v0.1.0</p>
            <h1 id="landing-title">FlowRune</h1>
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
      <Research />
      <section className="public-frame release-guide" id="start" aria-labelledby="guide-title">
        <div>
          <p className="public-kicker">First release · Linux x64</p>
          <h2 id="guide-title">Run FlowRune locally.</h2>
          <p>
            Choose the wheel for the CLI or the source archive for the private dashboard. Both
            include the same experimental rules.
          </p>
          <a
            className="entry-primary"
            href="https://github.com/Ronak-IIITD/FlowRune/releases/tag/v0.1.0"
          >
            Get v0.1.0 <span aria-hidden="true">↗</span>
          </a>
        </div>
        <div className="release-steps">
          <details open>
            <summary>How do I start the dashboard?</summary>
            <p>
              Install uv, Node.js 22 or newer and Bun 1.4.4 or newer. Verify the downloaded files
              against SHA256SUMS, extract the source archive and run <code>./start.sh</code> inside
              it. Open <code>127.0.0.1:3000</code> and use the key printed in your terminal.
            </p>
          </details>
          <details>
            <summary>What stays on my machine?</summary>
            <p>
              The dashboard sends snippets to the local API. Drafts live in browser memory. Exported
              reports can contain file paths, symbols and line numbers. Keep the dashboard and API
              on loopback.
            </p>
          </details>
          <details>
            <summary>How should I read an empty report?</summary>
            <p>
              Check the diagnostics first. A warning can mean analysis stopped early. Even a
              completed scan covers only the documented rules. Review unsupported paths separately.
            </p>
            <Link className="landing-secondary" href="/methodology">
              Read the coverage guide
            </Link>
          </details>
          <details>
            <summary>Which export should I use?</summary>
            <p>
              Use JSON for the full scan response, including diagnostics. For tools that import code
              analysis results, choose the CLI’s SARIF 2.1.0 export.
            </p>
          </details>
        </div>
      </section>
    </main>
  );
}
