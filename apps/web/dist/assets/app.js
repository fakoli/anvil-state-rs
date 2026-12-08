const KANBAN_COLUMNS = [
  "proposed",
  "drafted",
  "reviewed",
  "ready",
  "claimed",
  "in_progress",
  "blocked",
  "needs_review",
  "accepted",
  "done",
  "rejected",
  "closed",
];

let activeRepoId = null;
let repositories = [];

function setStatus(status, label) {
  const pill = document.getElementById("live-status");
  if (!pill) return;
  pill.dataset.status = status;
  pill.textContent = label;
}

function showBanner(message) {
  const banner = document.getElementById("status-banner");
  if (!banner) return;
  if (!message) {
    banner.hidden = true;
    banner.textContent = "";
    return;
  }
  banner.hidden = false;
  banner.textContent = message;
}

function renderRepoList() {
  const nav = document.getElementById("repo-list");
  if (!nav) return;
  nav.replaceChildren();
  for (const repo of repositories) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "repo-btn";
    btn.textContent = repo.label;
    btn.setAttribute("aria-current", repo.id === activeRepoId ? "true" : "false");
    btn.addEventListener("click", () => {
      activeRepoId = repo.id;
      renderRepoList();
      void loadSnapshot(repo.id);
    });
    nav.appendChild(btn);
  }
}

function renderBoard(snapshotResp) {
  const titleEl = document.getElementById("active-repo-title");
  const metaEl = document.getElementById("active-repo-meta");
  const board = document.getElementById("kanban-board");
  if (!board) return;

  if (titleEl) titleEl.textContent = snapshotResp.repository.label;
  if (metaEl) {
    metaEl.textContent = `${snapshotResp.machine.label} · ${snapshotResp.workflow.enabled ? "read-write" : "read-only"}`;
  }

  const tasks = snapshotResp.snapshot?.payload?.tasks ?? [];
  const grouped = new Map(KANBAN_COLUMNS.map((col) => [col, []]));
  for (const task of tasks) {
    const col = typeof task.status === "string" && task.status.length > 0 ? task.status : "unknown";
    if (!grouped.has(col)) {
      grouped.set(col, []);
    }
    grouped.get(col).push(task);
  }

  board.replaceChildren();
  for (const [col, items] of grouped.entries()) {
    const colEl = document.createElement("div");
    colEl.className = "kanban-column";
    const header = document.createElement("div");
    header.className = "kanban-column-header";
    const nameSpan = document.createElement("span");
    nameSpan.textContent = col.replaceAll("_", " ");
    const countSpan = document.createElement("span");
    countSpan.textContent = String(items.length);
    header.append(nameSpan, countSpan);
    colEl.appendChild(header);

    for (const task of items) {
      const card = document.createElement("article");
      card.className = "task-card";
      const idEl = document.createElement("div");
      idEl.className = "task-card-id";
      idEl.textContent = task.id;
      const bodyEl = document.createElement("div");
      bodyEl.className = "task-card-title";
      bodyEl.textContent = task.title;
      card.append(idEl, bodyEl);
      colEl.appendChild(card);
    }
    board.appendChild(colEl);
  }
}

async function loadSnapshot(repoId) {
  if (!repoId) return;
  try {
    const res = await fetch(`/api/v2/repositories/${encodeURIComponent(repoId)}/snapshot`, {
      credentials: "same-origin",
    });
    if (!res.ok) {
      showBanner(`Snapshot request failed (HTTP ${res.status}).`);
      return;
    }
    const data = await res.json();
    showBanner("");
    renderBoard(data);
  } catch (_err) {
    showBanner("Unable to load repository snapshot.");
  }
}

async function loadCatalog() {
  try {
    const res = await fetch("/api/v2/catalog", { credentials: "same-origin" });
    if (!res.ok) {
      showBanner(`Catalog request failed (HTTP ${res.status}).`);
      return;
    }
    const catalog = await res.json();
    repositories = Array.isArray(catalog.repositories) ? catalog.repositories : [];
    if (!activeRepoId && repositories.length > 0) {
      activeRepoId = repositories[0].id;
    }
    renderRepoList();
    if (activeRepoId) {
      await loadSnapshot(activeRepoId);
    }
  } catch (_err) {
    showBanner("Unable to reach Anvil State API v2.");
  }
}

function connectEvents() {
  const es = new EventSource("/api/v2/events");
  es.addEventListener("hello", () => {
    setStatus("connected", "Live");
  });
  es.addEventListener("frontier", () => {
    setStatus("connected", "Live");
    if (activeRepoId) {
      void loadSnapshot(activeRepoId);
    }
  });
  es.onerror = () => {
    setStatus("reconnecting", "Reconnecting");
  };
}

document.getElementById("refresh-btn")?.addEventListener("click", () => {
  void loadCatalog();
});

void loadCatalog();
connectEvents();
