(() => {
  "use strict";

  const state = {
    verdict: "VERIFIED_ILLEGAL",
    category: "",
    ispStatus: "",
    search: "",
    nextCursor: null,
    items: [],
    selectedFinding: null,
  };

  const $ = (id) => document.getElementById(id);

  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "className") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
      else if (v !== null && v !== undefined) node.setAttribute(k, String(v));
    }
    for (const child of children) {
      if (typeof child === "string") node.appendChild(document.createTextNode(child));
      else if (child) node.appendChild(child);
    }
    return node;
  }

  function addLog(text, kind = "") {
    const container = $("eventLog");
    const ts = new Date().toLocaleTimeString("id-ID", { hour12: false });
    const entry = el("div", {
      className: `log-entry ${kind}`.trim(),
      text: `[${ts}] ${text}`,
    });
    container.prepend(entry);
    while (container.children.length > 80) {
      container.removeChild(container.lastChild);
    }
  }

  async function api(path, options = {}) {
    const resp = await fetch(path, {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    if (!resp.ok) {
      const txt = await resp.text();
      throw new Error(`HTTP ${resp.status}: ${txt}`);
    }
    return resp.json();
  }

  function renderStats(snap) {
    const running = Boolean(snap.running);
    const badge = $("engineBadge");
    badge.textContent = running ? "RUNNING" : "STOPPED";
    badge.className = `status-pill ${running ? "running" : "stopped"}`;
    $("btnStart").disabled = running;
    $("btnStop").disabled = !running;

    const ctCount = (snap.active_ct_logs || []).length;
    $("workerBadge").textContent = `Worker: ${snap.worker_name || "local"} (${snap.partition || "0/1"})`;
    $("ctBadge").textContent = `CT Logs: ${ctCount}`;
    $("queueBadge").textContent = `Queue S1: ${snap.stage1_queue_size || 0} • S2: ${snap.stage2_queue_size || 0}`;

    const st = snap.stats || {};
    const isp = st.isp_status || {};
    const metrics = st.metrics || {};
    const batchSize = st.auto_csv_batch_size || 19;
    const pending = st.unexported_verified_pending || 0;
    const zipTarget = st.auto_zip_every_csv || 50;
    const unzippedCsv = st.unzipped_csv_pending || 0;

    $("kpiVerified").textContent = (st.verified_illegal || 0).toLocaleString("id-ID");
    $("kpiIspSplit").textContent = `Unblocked: ${(isp.ACTIVE_UNBLOCKED || 0).toLocaleString("id-ID")} • Blocked ISP: ${(isp.BLOCKED_BY_ISP || 0).toLocaleString("id-ID")}`;

    $("kpiBatchTarget").textContent = String(batchSize);
    $("kpiBatchTarget2").textContent = String(batchSize);
    $("kpiBatchProgress").textContent = String(pending);
    const pct = Math.min(100, Math.round((pending / Math.max(1, batchSize)) * 100));
    $("batchProgressBar").style.width = `${pct}%`;
    $("kpiBatchTotal").textContent = `${st.csv_batches_total || 0} CSV • ${st.zip_archives_total || 0} ZIP`;
    $("zipProgressMeta").textContent = `${unzippedCsv} / ${zipTarget} CSV`;

    $("kpiReview").textContent = (st.needs_review || 0).toLocaleString("id-ID");
    $("kpiCtScanned").textContent = (metrics.ct_entries_processed || 0).toLocaleString("id-ID");
    $("kpiCtMatched").textContent = `Kandidat cocok: ${(metrics.ct_candidates_matched || 0).toLocaleString("id-ID")}`;
    $("kpiCrawled").textContent = `${(metrics.urls_crawled_stage1 || 0).toLocaleString("id-ID")} / ${(metrics.urls_crawled_stage2 || 0).toLocaleString("id-ID")}`;
    $("kpiBenign").textContent = `Benign tersaring: ${(metrics.benign_filtered || 0).toLocaleString("id-ID")}`;
  }

  function updateExportLinks() {
    const params = new URLSearchParams();
    params.set("verdict", state.verdict || "ALL");
    if (state.category) params.set("category", state.category);
    if (state.ispStatus) params.set("isp_status", state.ispStatus);
    $("btnExportCsv").href = `/api/export/stream?fmt=csv&${params.toString()}`;
    $("btnExportJsonl").href = `/api/export/stream?fmt=jsonl&${params.toString()}`;
  }

  function buildFindingRow(item) {
    const verdictBadge = item.verdict === "VERIFIED_ILLEGAL"
      ? el("span", { className: "badge badge-red", text: `${item.risk_score} • ILLEGAL` })
      : el("span", { className: "badge badge-amber", text: `${item.risk_score} • REVIEW` });

    const reviewSub = el("div", { className: "url-sub", text: item.review_status || "" });

    const catClass = item.category === "SISIPAN_JUDOL" ? "badge-amber"
      : item.category === "JUDOL" ? "badge-red"
      : "badge-blue";

    const ispBadge = item.isp_status === "ACTIVE_UNBLOCKED"
      ? el("span", { className: "badge badge-red", text: "UNBLOCKED" })
      : item.isp_status === "BLOCKED_BY_ISP"
      ? el("span", { className: "badge badge-green", text: "BLOCKED ISP" })
      : el("span", { className: "badge badge-muted", text: item.isp_status || "UNKNOWN" });

    const evidenceNodes = [];
    if (item.screenshot_path) evidenceNodes.push(el("span", { className: "badge badge-blue", text: "SHOT" }));
    if (item.cloaking_detected) evidenceNodes.push(el("span", { className: "badge badge-amber", text: "CLOAK" }));
    if ((item.confidence_groups || []).length) {
      evidenceNodes.push(el("div", { className: "url-sub", text: (item.confidence_groups || []).join(", ") }));
    }

    const batchNode = item.csv_batch_id
      ? el("span", { className: "badge badge-green", text: `#${item.csv_batch_id}` })
      : el("span", { className: "badge badge-muted", text: "pending" });

    const urlCell = el("td", { className: "url-cell" }, [
      el("div", { className: "domain-line", text: item.domain }),
      el("div", { className: "url-sub", text: item.final_url || item.url }),
      item.title ? el("div", { className: "title-sub", text: item.title.slice(0, 90) }) : null,
    ]);

    return el("tr", {}, [
      el("td", { text: `#${item.id}` }),
      el("td", {}, [verdictBadge, reviewSub]),
      el("td", {}, [el("span", { className: `badge ${catClass}`, text: item.category })]),
      urlCell,
      el("td", {}, [ispBadge]),
      el("td", {}, evidenceNodes),
      el("td", {}, [batchNode]),
      el("td", {}, [
        el("button", {
          className: "btn btn-xs",
          type: "button",
          text: "Inspect",
          onClick: () => openDetailModal(item.id),
        }),
      ]),
    ]);
  }

  function renderFindingsTable(append = false) {
    const tbody = $("findingsBody");
    if (!append) tbody.replaceChildren();
    if (!state.items.length) {
      tbody.replaceChildren(
        el("tr", {}, [
          el("td", {
            colspan: "8",
            className: "empty-cell",
            text: "Belum ada temuan sesuai filter ini.",
          }),
        ])
      );
    } else if (!append) {
      for (const item of state.items) tbody.appendChild(buildFindingRow(item));
    }
    $("tableMeta").textContent = `Menampilkan ${state.items.length} temuan`;
    $("btnLoadMore").hidden = !state.nextCursor;
  }

  async function loadFindings(append = false) {
    const params = new URLSearchParams({ limit: "50" });
    if (state.verdict) params.set("verdict", state.verdict);
    if (state.category) params.set("category", state.category);
    if (state.ispStatus) params.set("isp_status", state.ispStatus);
    if (state.search) params.set("search", state.search);
    if (append && state.nextCursor) params.set("before_id", String(state.nextCursor));

    const data = await api(`/api/findings?${params.toString()}`);
    if (append) {
      const tbody = $("findingsBody");
      for (const item of data.items) {
        state.items.push(item);
        tbody.appendChild(buildFindingRow(item));
      }
    } else {
      state.items = data.items || [];
    }
    state.nextCursor = data.next_cursor;
    renderFindingsTable(append);
    updateExportLinks();
  }

  async function loadBatches() {
    const data = await api("/api/batches");
    const list = $("batchesList");
    list.replaceChildren();
    const batches = data.batches || [];
    if (!batches.length) {
      list.appendChild(
        el("div", {
          className: "empty-cell",
          text: `Belum ada batch CSV. File otomatis dibuat setiap ${data.batch_size || 19} link ilegal tervalidasi.`,
        })
      );
      return;
    }
    for (const b of batches) {
      const row = el("div", { className: "batch-item" }, [
        el("div", {}, [
          el("div", { className: "batch-name", text: `Batch #${b.batch_no} (${b.item_count} link)` }),
          el("div", { className: "batch-meta", text: `${b.filename} • ${b.created_at_utc}` }),
        ]),
        el("a", {
          className: "btn btn-xs btn-primary",
          href: `/api/batches/${encodeURIComponent(b.filename)}/download`,
          text: "CSV",
        }),
      ]);
      list.appendChild(row);
    }
  }

  async function loadZips() {
    const data = await api("/api/zips");
    const list = $("zipsList");
    list.replaceChildren();
    const zips = data.zips || [];
    if (!zips.length) {
      list.appendChild(
        el("div", {
          className: "empty-cell",
          text: `Belum ada arsip ZIP. Otomatis dibuat setiap ${data.zip_every_csv || 50} file CSV.`,
        })
      );
      return;
    }
    for (const z of zips) {
      const row = el("div", { className: "batch-item" }, [
        el("div", {}, [
          el("div", { className: "batch-name", text: `ZIP #${z.zip_no} (${z.csv_count} CSV • ${z.total_links} link)` }),
          el("div", { className: "batch-meta", text: `${z.filename} • ${z.created_at_utc}` }),
        ]),
        el("a", {
          className: "btn btn-xs btn-primary",
          href: `/api/zips/${encodeURIComponent(z.filename)}/download`,
          text: "ZIP",
        }),
      ]);
      list.appendChild(row);
    }
  }

  async function loadClusters() {
    const data = await api("/api/clusters?limit=25&min_domains=2");
    const list = $("clustersList");
    list.replaceChildren();
    const clusters = data.clusters || [];
    if (!clusters.length) {
      list.appendChild(
        el("div", {
          className: "empty-cell",
          text: 'Belum ada klaster multi-domain. Klik "Cluster" untuk mengorelasikan temuan.',
        })
      );
      return;
    }
    for (const c of clusters) {
      const piv = (c.shared_pivots || []).slice(0, 2).join(", ") || "-";
      const row = el("div", { className: "batch-item" }, [
        el("div", {}, [
          el("div", { className: "batch-name", text: `${c.cluster_id} • ${c.domain_count} domain (${c.primary_category})` }),
          el("div", { className: "batch-meta", text: `Pivot: ${piv}` }),
        ]),
        el("span", { className: "badge badge-amber", text: `${c.finding_count} URL` }),
      ]);
      list.appendChild(row);
    }
  }

  async function openDetailModal(findingId) {
    const item = await api(`/api/findings/${findingId}`);
    state.selectedFinding = item;
    $("modalTitle").textContent = `#${item.id} • ${item.domain} (${item.category})`;
    $("modalSubtitle").textContent = `${item.verdict} • Skor ${item.risk_score}/100 • Review: ${item.review_status} • ISP: ${item.isp_status}`;

    const body = $("modalBody");
    body.replaceChildren();

    if (item.screenshot_path) {
      body.appendChild(
        el("div", { className: "screenshot-frame" }, [
          el("img", {
            src: `/api/screenshots/${encodeURIComponent(item.screenshot_path)}?t=${Date.now()}`,
            alt: `Screenshot ${item.domain}`,
          }),
        ])
      );
    } else {
      body.appendChild(
        el("div", {
          className: "detail-box muted small",
          text: "Belum ada screenshot Stage 2. Klik 'Capture Screenshot Now' untuk mengambil bukti WebP secara on-demand.",
        })
      );
    }

    const grid = el("div", { className: "detail-grid" }, [
      el("div", { className: "detail-box" }, [
        el("h3", { text: "URL & Metadata" }),
        el("div", { className: "detail-kv", text: `Cluster: ${item.cluster_id || "-"}` }),
        el("div", { className: "detail-kv", text: `URL: ${item.url}` }),
        el("div", { className: "detail-kv", text: `Final: ${item.final_url}` }),
        el("div", { className: "detail-kv", text: `Title: ${item.title || "-"}` }),
        el("div", { className: "detail-kv", text: `HTML SHA-256: ${item.html_sha256 ? item.html_sha256.slice(0, 24) + "..." : "-"}` }),
      ]),
      el("div", { className: "detail-box" }, [
        el("h3", { text: "Infrastruktur, DNS & RDAP" }),
        el("div", { className: "detail-kv", text: `ISP Status: ${item.isp_status} ${item.isp_block_reason ? "(" + item.isp_block_reason + ")" : ""}` }),
        el("div", { className: "detail-kv", text: `IP / ASN: ${item.resolved_ip || "-"} • ${item.asn_org || "-"}` }),
        el("div", { className: "detail-kv", text: `Registrar: ${item.registrar || "-"} (${item.registrar_abuse_email || "-"})` }),
        el("div", { className: "detail-kv", text: `NS: ${(item.ns_records || []).join(", ") || "-"}` }),
        el("div", { className: "detail-kv", text: `Tema / Cert: ${item.theme_engine || "-"} (${item.theme_hash || "-"}) • Cert ${(item.cert_sha256 || "-").slice(0, 12)}` }),
      ]),
    ]);
    body.appendChild(grid);

    const osintBox = el("div", { className: "detail-grid" }, [
      el("div", { className: "detail-box" }, [
        el("h3", { text: "Rel Pembayaran & Kontak Publik" }),
        el("div", { className: "detail-kv", text: `Payment Rails: ${(item.payment_rails || []).join(", ") || "-"}` }),
        el("div", { className: "detail-kv", text: `Kontak Publik: ${(item.public_contacts || []).join(", ") || "-"}` }),
      ]),
      el("div", { className: "detail-box" }, [
        el("h3", { text: "Jejak Iklan & Tracker" }),
        el("div", { className: "detail-kv", text: `Trackers: ${(item.trackers || []).join(", ") || "-"}` }),
        el("div", { className: "detail-kv", text: `Ad Trails: ${(item.ad_trails || []).join(", ") || "-"}` }),
      ]),
    ]);
    body.appendChild(osintBox);

    if (item.cloaking_detected) {
      body.appendChild(
        el("div", { className: "detail-box" }, [
          el("h3", { text: "Cloaking Evidence" }),
          el("div", { className: "detail-kv", text: item.cloaking_notes || "Cloaking terdeteksi" }),
        ])
      );
    }

    const sigItems = (item.signals || []).map((s) =>
      el("li", { text: `[${s.group}] ${s.code} (${s.weight >= 0 ? "+" : ""}${s.weight}) — ${s.detail}` })
    );
    body.appendChild(
      el("div", { className: "detail-box" }, [
        el("h3", { text: `Sinyal Validasi (${(item.confidence_groups || []).join(", ") || "-"})` }),
        el("ul", { className: "signal-list" }, sigItems.length ? sigItems : [el("li", { text: "Tidak ada sinyal" })]),
      ])
    );

    const redirects = item.redirect_chain || [];
    if (redirects.length) {
      body.appendChild(
        el("div", { className: "detail-box" }, [
          el("h3", { text: `Redirect Chain (${redirects.length} hop)` }),
          el("div", { className: "detail-kv", text: redirects.join("  ->  ") }),
        ])
      );
    }

    $("detailModal").hidden = false;
  }

  function closeModal() {
    $("detailModal").hidden = true;
    state.selectedFinding = null;
  }

  function connectSSE() {
    const es = new EventSource("/api/events");
    es.addEventListener("stats", (ev) => {
      try { renderStats(JSON.parse(ev.data)); } catch (_) {}
    });
    es.addEventListener("engine_status", (ev) => {
      try {
        const d = JSON.parse(ev.data);
        addLog(`Engine ${d.running ? "STARTED" : "STOPPED"}`);
        api("/api/status").then(renderStats).catch(() => {});
      } catch (_) {}
    });
    es.addEventListener("ct_logs_ready", (ev) => {
      try {
        const d = JSON.parse(ev.data);
        addLog(`Terhubung ke ${d.count} server CT Log resmi: ${(d.logs || []).join(", ")}`);
      } catch (_) {}
    });
    es.addEventListener("finding", (ev) => {
      try {
        const f = JSON.parse(ev.data);
        addLog(
          `[${f.verdict}] ${f.category} (${f.risk_score}) ${f.domain} [${f.isp_status}]`,
          f.verdict === "VERIFIED_ILLEGAL" ? "verified" : ""
        );
        // Prepend smoothly if matches active filters
        if ((!state.verdict || f.verdict === state.verdict) && (!state.category || f.category === state.category) && !state.search) {
          if (!state.items.some((x) => x.id === f.id)) {
            state.items.unshift(f);
            if (state.items.length > 100) state.items.pop();
            renderFindingsTable(false);
          }
        }
      } catch (_) {}
    });
    es.addEventListener("csv_batch_exported", (ev) => {
      try {
        const b = JSON.parse(ev.data);
        addLog(`AUTO-CSV BATCH #${b.batch_no} DIBUAT (${b.item_count} link): ${b.filename}`, "csv");
        loadBatches().catch(() => {});
        loadFindings(false).catch(() => {});
      } catch (_) {}
    });
    es.addEventListener("zip_archive_created", (ev) => {
      try {
        const z = JSON.parse(ev.data);
        addLog(`AUTO-ZIP #${z.zip_no} DIBUAT (${z.csv_count} CSV / ${z.total_links} link): ${z.filename}`, "csv");
        loadZips().catch(() => {});
      } catch (_) {}
    });
    es.onerror = () => {
      // Browser auto-reconnects EventSource
    };
  }

  function bindEvents() {
    $("btnStart").addEventListener("click", async () => {
      try {
        const snap = await api("/api/engine/start", { method: "POST", body: JSON.stringify({ ct_enabled: true }) });
        renderStats(snap);
      } catch (e) { addLog(`Gagal start: ${e.message}`); }
    });

    $("btnStop").addEventListener("click", async () => {
      try {
        const snap = await api("/api/engine/stop", { method: "POST" });
        renderStats(snap);
      } catch (e) { addLog(`Gagal stop: ${e.message}`); }
    });

    $("verdictTabs").addEventListener("click", (ev) => {
      const btn = ev.target.closest(".tab");
      if (!btn) return;
      document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
      btn.classList.add("active");
      state.verdict = btn.dataset.verdict || "";
      loadFindings(false).catch(() => {});
    });

    $("filterCategory").addEventListener("change", (ev) => {
      state.category = ev.target.value;
      loadFindings(false).catch(() => {});
    });
    $("filterIsp").addEventListener("change", (ev) => {
      state.ispStatus = ev.target.value;
      loadFindings(false).catch(() => {});
    });

    let searchTimer = null;
    $("filterSearch").addEventListener("input", (ev) => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        state.search = ev.target.value.trim();
        loadFindings(false).catch(() => {});
      }, 280);
    });

    $("btnRefresh").addEventListener("click", () => {
      loadFindings(false).catch(() => {});
      loadBatches().catch(() => {});
      loadZips().catch(() => {});
      api("/api/status").then(renderStats).catch(() => {});
    });

    $("btnLoadMore").addEventListener("click", () => loadFindings(true).catch(() => {}));

    $("btnFlushBatch").addEventListener("click", async () => {
      try {
        const res = await api("/api/batches/flush", { method: "POST" });
        if (res.flushed) {
          addLog(`Flush manual: Batch #${res.batch.batch_no} (${res.batch.item_count} link) dibuat`, "csv");
          await loadBatches();
          await loadFindings(false);
        } else {
          addLog(res.message || "Tidak ada data untuk di-flush.");
        }
      } catch (e) { addLog(`Flush error: ${e.message}`); }
    });

    $("btnFlushZip").addEventListener("click", async () => {
      try {
        const res = await api("/api/zips/flush", { method: "POST" });
        if (res.flushed) {
          addLog(`Flush manual: ZIP #${res.zip.zip_no} (${res.zip.csv_count} CSV) dibuat`, "csv");
          await loadZips();
        } else {
          addLog(res.message || "Tidak ada CSV untuk di-ZIP.");
        }
      } catch (e) { addLog(`Flush ZIP error: ${e.message}`); }
    });

    $("btnRebuildClusters").addEventListener("click", async () => {
      try {
        const res = await api("/api/clusters/rebuild", { method: "POST" });
        addLog(`Klaster dibangun: ${res.clusters_total} klaster (${res.multi_domain_clusters} multi-domain)`, "csv");
        await loadClusters();
        await loadFindings(false);
      } catch (e) { addLog(`Cluster error: ${e.message}`); }
    });

    $("btnGenReports").addEventListener("click", async () => {
      try {
        const res = await api("/api/reports/generate", { method: "POST" });
        addLog(`Dossier & Abuse Report selesai (${res.clusters_reported} klaster) -> ${res.output_dir}`, "csv");
        await loadClusters();
      } catch (e) { addLog(`Report error: ${e.message}`); }
    });

    $("btnInjectSeeds").addEventListener("click", async () => {
      const raw = $("seedInput").value.trim();
      const urls = raw.split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean);
      if (!urls.length) return;
      try {
        const res = await api("/api/seeds", {
          method: "POST",
          body: JSON.stringify({ urls, force_browser: $("seedForceBrowser").checked }),
        });
        $("seedFeedback").textContent = `${res.accepted_count} seed dimasukkan ke antrean crawl.`;
        $("seedInput").value = "";
        addLog(`Manual seeds ditambahkan: ${res.accepted_count} URL`);
      } catch (e) {
        $("seedFeedback").textContent = `Gagal: ${e.message}`;
      }
    });

    $("btnCloseModal").addEventListener("click", closeModal);
    $("detailModal").addEventListener("click", (ev) => {
      if (ev.target === $("detailModal")) closeModal();
    });

    $("btnConfirmIllegal").addEventListener("click", async () => {
      if (!state.selectedFinding) return;
      await api(`/api/findings/${state.selectedFinding.id}/review`, {
        method: "PATCH",
        body: JSON.stringify({ review_status: "HUMAN_CONFIRMED" }),
      });
      await openDetailModal(state.selectedFinding.id);
      await loadFindings(false);
    });

    $("btnMarkFp").addEventListener("click", async () => {
      if (!state.selectedFinding) return;
      await api(`/api/findings/${state.selectedFinding.id}/review`, {
        method: "PATCH",
        body: JSON.stringify({ review_status: "FALSE_POSITIVE" }),
      });
      await openDetailModal(state.selectedFinding.id);
      await loadFindings(false);
    });

    $("btnCaptureShot").addEventListener("click", async () => {
      if (!state.selectedFinding) return;
      const btn = $("btnCaptureShot");
      btn.disabled = true;
      btn.textContent = "Capturing...";
      try {
        await api(`/api/findings/${state.selectedFinding.id}/screenshot`, { method: "POST" });
        await openDetailModal(state.selectedFinding.id);
        await loadFindings(false);
      } catch (e) {
        addLog(`Screenshot gagal: ${e.message}`);
      } finally {
        btn.disabled = false;
        btn.textContent = "Capture Screenshot Now";
      }
    });

    $("btnCopyUrl").addEventListener("click", async () => {
      if (!state.selectedFinding) return;
      try {
        await navigator.clipboard.writeText(state.selectedFinding.final_url || state.selectedFinding.url);
        addLog(`URL disalin: ${state.selectedFinding.domain}`);
      } catch (_) {}
    });
  }

  async function init() {
    bindEvents();
    try {
      const snap = await api("/api/status");
      renderStats(snap);
    } catch (_) {}
    await Promise.all([loadFindings(false).catch(() => {}), loadBatches().catch(() => {}), loadZips().catch(() => {}), loadClusters().catch(() => {})]);
    connectSSE();
  }

  init();
})();
