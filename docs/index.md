---
template: home.html
title: Anvil State — Durable, evidence-gated state for agent teams
description: Coordinate tasks and claims through a Central Hub while each agent runs Git and tests locally.
---

<section class="hero anvil-ink">
  <div class="wrap">
    <div class="hero__intro">
      <p class="kicker">Central Hub · Local execution</p>
      <h1 class="hero__title">
        <span>System of record</span>
        <span class="is-accent">for agent teams.</span>
      </h1>
      <p class="hero__lede">
        One Central Hub coordinates tasks, claims and verification results. Each machine runs the CLI and stdio MCP server, creates Git worktrees and runs tests locally. Standalone mode needs no configuration.
      </p>

      <div class="install-picker" data-install-picker>
        <div class="install-tabs" role="tablist" aria-label="Operating system" data-install-tabs>
          <button
            type="button"
            class="install-tab is-active"
            role="tab"
            aria-selected="true"
            id="install-macos"
            aria-controls="install-commands"
            data-install-tab="macos"
            data-install-prompt="$"
            data-install-value="curl -fsSL https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.sh | sh"
          >macOS</button>
          <button
            type="button"
            class="install-tab"
            role="tab"
            aria-selected="false"
            tabindex="-1"
            id="install-linux"
            aria-controls="install-commands"
            data-install-tab="linux"
            data-install-prompt="$"
            data-install-value="curl -fsSL https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.sh | sh"
          >Linux</button>
          <button
            type="button"
            class="install-tab"
            role="tab"
            aria-selected="false"
            tabindex="-1"
            id="install-windows"
            aria-controls="install-commands"
            data-install-tab="windows"
            data-install-prompt="&gt;"
            data-install-value="docker build -t anvil-rs:local .&#10;docker run --rm --read-only --network none anvil-rs:local --version"
            aria-describedby="windows-setup"
          >Windows</button>
        </div>
        <p class="hero__hint" id="windows-setup" hidden>
          Set Docker Desktop to Linux container mode. Run these commands from the repository root.
          <a href="container-deployment/">Container guide</a>
        </p>
        <div class="install" id="install-commands" role="tabpanel" aria-labelledby="install-macos">
          <code class="install__cmd" data-install-cmd data-prompt="$">curl -fsSL https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.sh | sh</code>
          <button
            type="button"
            class="install__copy"
            data-copy="curl -fsSL https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.sh | sh"
          >
            <span class="install__icons" aria-hidden="true">
              <svg class="install__icon-copy" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5">
                <rect x="5" y="5" width="9" height="9" rx="1.5"></rect>
                <path d="M11 5V3.5A1.5 1.5 0 0 0 9.5 2h-6A1.5 1.5 0 0 0 2 3.5v6A1.5 1.5 0 0 0 3.5 11H5"></path>
              </svg>
              <svg class="install__icon-done" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8">
                <path d="M3 8.5 6.5 12 13 4.5"></path>
              </svg>
            </span>
            <span class="install__label" data-copy-label>Copy</span>
          </button>
          <span class="sr-only" role="status" aria-live="polite" data-copy-status></span>
        </div>
      </div>

      <div class="hero__actions">
        <a class="btn btn--primary" href="hub-mode/">Set up Central Hub</a>
        <a class="btn btn--ghost" href="installation/">Install &amp; Connect</a>
      </div>

      <ul class="hero__facts">
        <li>12 MCP tools</li>
        <li>CLI · MCP · Embedded Web UI</li>
        <li>SQLite WAL + SHA-256 event log</li>
        <li>MIT / Apache-2.0</li>
      </ul>
    </div>

    <div class="stage">
      <div class="stage__head">
        <h2 class="stage__title">Watch a real <code>anvil-rs</code> session</h2>
        <p class="stage__sub">
          Watch a standalone project block a conflicting claim and verify a committed change in a clean copy.
        </p>
      </div>

      <div class="term" data-term data-src="demo/session.json" data-fallback-href="getting-started/">
        <div class="term__chrome">
          <div class="term__dots" aria-hidden="true"><i></i><i></i><i></i></div>
          <span class="term__path">~/shortener</span>
          <div class="term__now">
            <span class="term__count" data-term-count></span>
            <span class="term__caption" data-term-caption></span>
          </div>
          <div class="term__controls">
            <button type="button" class="term__btn" data-term-prev aria-label="Previous step">Prev</button>
            <button type="button" class="term__btn" data-term-toggle>
              <span data-term-toggle-label>Play</span>
            </button>
            <button type="button" class="term__btn" data-term-next aria-label="Next step">Next</button>
          </div>
        </div>
        <div class="term__body">
          <ol class="term__steps" data-term-steps aria-label="Session steps"></ol>
          <div class="term__screen" data-term-screen tabindex="0" aria-label="Terminal output"></div>
        </div>
        <div class="sr-only" role="status" aria-live="polite" data-term-status></div>
      </div>

      <p class="term__foot">
        Every line is captured by <code>scripts/record-site-demo.sh</code> with no hand-edited output.
      </p>
    </div>
  </div>
</section>

<section class="band" id="how-it-works">
  <div class="wrap">
    <div class="head">
      <p class="kicker">How It Works</p>
      <h2 class="title">Four steps from intent to verified commit</h2>
      <p class="lede">
        Keep verified work moving. Coordinate overlapping edits, let independent tasks run in parallel, and interrupt the owner only when a decision requires human authority.
      </p>
    </div>

    <figure class="art">
      <img src="img/how-it-works.webp" alt="Four-step Anvil State loop diagram: Init and Plan, Claim and Isolate, Automatic Proof, and Review and Land" loading="lazy">
    </figure>

    <ol class="loop pillars">
      <li>
        <h3>Init &amp; Plan</h3>
        <p>Enroll your project on the Hub or initialize a new standalone project. Add a task with <code>anvil-rs add</code> or <a href="guides/delivery-loop/#planned-path-prd-to-ready-tasks">plan an approved PRD</a>.</p>
      </li>
      <li>
        <h3>Claim &amp; Isolate</h3>
        <p><code>anvil-rs claim</code> reserves the task and its declared files. Open the worktree on the claiming machine.</p>
      </li>
      <li>
        <h3>Automatic Proof</h3>
        <p>Commit your changes and run <code>anvil-rs submit &lt;task&gt; --wait</code>. Hub clients run checks locally and send evidence for review.</p>
      </li>
      <li>
        <h3>Review &amp; Land</h3>
        <p>Review the evidence, verify the pull request and confirm the merge before <a href="guides/delivery-loop/#review-and-land">recording a landing</a>.</p>
      </li>
    </ol>
  </div>
</section>

<section class="band band--alt band--rule" id="pillars">
  <div class="wrap">
    <div class="head">
      <p class="kicker">Built in Rust</p>
      <h2 class="title">One binary for agents and operators</h2>
      <p class="lede">
        One Rust executable includes the CLI, MCP server and Hub. SQLite stores project state without a separate database server.
      </p>
    </div>

    <div class="grid grid--2">
      <article class="card">
        <p class="card__label">Performance</p>
        <h3 class="card__title">Release timing checks</h3>
        <p class="card__text">CI checks release builds against budgets of 10 ms for CLI cold start and 50 ms for a 1,000-task snapshot.</p>
      </article>
      <article class="card">
        <p class="card__label">Coordination</p>
        <h3 class="card__title">Exclusive leases &amp; Git worktrees</h3>
        <p class="card__text">Independent tasks can run in parallel. Anvil refuses conflicting claims while a lease is active.</p>
      </article>
      <article class="card">
        <p class="card__label">Integration</p>
        <h3 class="card__title">Connect a coding agent</h3>
        <p class="card__text">Preview <code>anvil-rs install codex</code> or see <a href="installation/#connect-a-coding-agent-harness">setup and rollback</a> for Claude Code, Pi and Antigravity.</p>
      </article>
      <article class="card">
        <p class="card__label">Observability</p>
        <h3 class="card__title">Embedded Web Workbench</h3>
        <p class="card__text">Run <code>anvil-rs web</code> to inspect tasks and claims at <code>127.0.0.1:8780</code>. The Workbench starts read-only.</p>
      </article>
    </div>

    <div class="pillars">
      <p class="pillars__lead">Live Web Workbench served straight from <code>anvil-rs web</code></p>
      <figure class="art">
        <img src="img/web/01-workbench-dark.webp" alt="Anvil State Web Workbench in Forge Dark theme showing active claims, ready queue, and task cockpit" loading="lazy">
      </figure>
    </div>
  </div>
</section>

<section class="band band--rule" id="architecture">
  <div class="wrap">
    <div class="head">
      <p class="kicker">Architecture</p>
      <h2 class="title">Append-only ledger, atomic SQLite projection</h2>
      <p class="lede">
        CLI, MCP, and Web Workbench share the exact same domain transitions, file-overlap guards, and event-sourced storage layer.
      </p>
    </div>

    <figure class="art">
      <img src="img/architecture-crates.webp" alt="Anvil State Rust crates and the events.jsonl and SQLite WAL storage layer" loading="lazy">
    </figure>

    <div class="more">
      <a href="state-location/">Where state lives</a>
      <a href="glossary/">Canonical glossary</a>
      <a href="proof/">Automatic proof guarantees</a>
    </div>
  </div>
</section>

<section class="band proof anvil-ink band--rule" id="proof">
  <div class="wrap">
    <div class="head">
      <p class="kicker kicker--proof">Automatic Proof</p>
      <h2 class="title">Standalone checks verify the committed tree</h2>
      <p class="lede">
        Standalone automatic proof runs planned checks in an isolated clean copy or reuses qualifying results. For shared projects, see <a href="hub-mode/#work-from-a-client">Hub submission and review</a>.
      </p>
    </div>

    <div class="terms">
      <div class="terms--does">
        <h3>What a passing proof guarantees</h3>
        <ul>
          <li>Clean Git tree identity bound to the exact commit SHA and tree SHA.</li>
          <li>Check results from an isolated copy outside the agent worktree.</li>
          <li>Atomic event-log and SQLite WAL commit pairing proof with completion.</li>
          <li>Visibility when existing tests were modified, skipped, or replaced.</li>
        </ul>
      </div>
      <div class="terms--doesnt">
        <h3>What it does not claim</h3>
        <ul>
          <li>Weak checks still require review.</li>
          <li>Local results cover the toolchain and OS that ran the checks.</li>
          <li>External services outside the Git tree are not hermetically sandboxed.</li>
        </ul>
      </div>
    </div>

    <div class="more">
      <a href="proof/">Read full proof guarantees</a>
      <a href="proof-cases/">Inspect all 22 CI proof cases</a>
    </div>
  </div>
</section>

<section class="band close anvil-ink band--rule">
  <div class="wrap close__inner">
    <p class="kicker">Ready in under a minute</p>
    <h2 class="title">Ship your first verified task</h2>
    <p class="lede">
      Follow the eight-command walkthrough in standalone mode or connect your coding agent.
    </p>
    <div class="hero__actions">
      <a class="btn btn--primary" href="getting-started/">Start the Walkthrough</a>
      <a class="btn btn--ghost" href="installation/">Installation &amp; Harnesses</a>
    </div>
  </div>
</section>
