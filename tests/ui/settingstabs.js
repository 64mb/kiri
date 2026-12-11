// every Settings tab opens, including Import with or without a source
const R = [];
const t = (name, fn) => { try { fn(); R.push("PASS " + name); } catch (e) { R.push("FAIL " + name + ": " + e.message); } };
kiri.on({ type: "importsources", sources: [] });
show("settings");
for (const id of [...document.querySelectorAll("[data-stab]")].map((b) => b.dataset.stab)) {
  t(`Settings → ${id} opens`, () => {
    document.querySelector(`[data-stab="${id}"]`).click();
    if (document.querySelector(`[data-stab="${id}"]`)?.getAttribute("aria-current") !== "true") throw new Error("tab didn't switch");
  });
}
t("Import with no sources has no source picker or loading message", () => {
  document.querySelector('[data-stab="import"]').click();
  const pane = document.querySelector(".settings .pane");
  if (pane?.textContent.trim() !== "Import" || $("import-source")) throw new Error("unexpected empty pane: " + pane?.textContent);
});
t("Import requests inventory for the selected Colima profile", () => {
  kiri.on({ type: "importsources", sources: [{ id: "colima", label: "Colima", running: true }, { id: "colima-dev", label: "Colima (dev)", running: true }] });
  const select = $("import-source");
  if (!select || select.value !== "colima") throw new Error("missing default Colima source");
  sent.length = 0;
  select.value = "colima-dev";
  select.dispatchEvent(new Event("change"));
  if (!sent.some((m) => m.type === "inventory" && m.name === "colima-dev")) throw new Error("the selected profile did not reach the bridge");
  if ($("import-source")?.value !== "colima-dev") throw new Error("the picker lost the selected profile");
});
report(R);
