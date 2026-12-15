(() => {
  "use strict";
  const form = document.getElementById("risk-filter");
  if (!form) return;
  const query = document.getElementById("risk-query");
  const level = document.getElementById("risk-level");
  const source = document.getElementById("risk-source");
  const mapped = document.getElementById("risk-mapped");
  const kev = document.getElementById("risk-kev");
  const count = document.getElementById("risk-count");
  const empty = document.getElementById("risk-empty");
  const clean = (s) => s.normalize("NFKC").toLocaleLowerCase("zh-Hant");
  const entries = Array.from(document.querySelectorAll("details.risk")).map(node => ({
    node,
    search: clean(node.textContent),
    level: node.dataset.level,
    sources: node.dataset.sources.split(" "),
    mapped: node.dataset.mapped === "1",
    kev: node.dataset.kev === "1"
  }));
  function refresh() {
    const words = clean(query.value).trim().split(/\s+/u).filter(Boolean);
    let visible = 0;
    for (const row of entries) {
      const show = (!level.value || row.level === level.value) &&
        (!source.value || row.sources.includes(source.value)) &&
        (!mapped.checked || row.mapped) &&
        (!kev.checked || row.kev) &&
        words.every(word => row.search.includes(word));
      row.node.hidden = !show;
      visible += Number(show);
    }
    count.textContent = "顯示 " + visible + " / " + entries.length + " 筆";
    empty.hidden = visible !== 0;
  }
  form.addEventListener("input", refresh);
  form.addEventListener("change", refresh);
  form.addEventListener("submit", event => { event.preventDefault(); refresh(); });
  document.getElementById("risk-reset").addEventListener("click", () => {
    form.reset();
    refresh();
    query.focus();
  });
  refresh();
  form.hidden = false;
})();
