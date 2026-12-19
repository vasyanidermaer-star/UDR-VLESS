"use strict";
(() => {
  const root = document.documentElement;
  const preference = window.matchMedia("(prefers-color-scheme: dark)");
  const key = "udr-vless-theme";
  let choice = "system";
  const apply = value => {
    choice = value === "dark" || value === "light" ? value : "system";
    root.dataset.theme = choice === "system" ? (preference.matches ? "dark" : "light") : choice;
    const select = document.getElementById("theme");
    if (select) select.value = choice;
  };
  try { apply(localStorage.getItem(key)); } catch { apply("system"); }
  if (preference.addEventListener) preference.addEventListener("change", () => apply(choice));
  else preference.addListener(() => apply(choice));
  addEventListener("storage", event => {
    if (event.key === key || event.key === null) apply(event.newValue);
  });
  document.addEventListener("DOMContentLoaded", () => {
    const select = document.getElementById("theme");
    apply(choice);
    select.addEventListener("change", () => {
      apply(select.value);
      try {
        if (choice === "system") localStorage.removeItem(key);
        else localStorage.setItem(key, choice);
      } catch { /* The current tab still works with storage disabled. */ }
    });
  });
})();
