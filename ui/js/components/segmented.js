// RADAR-13 · the segmented switch: a radio group drawn as one control.
//
//   segmented({
//     label: "Вид",                               accessible name of the group
//     options: [{ value: "chart", label: "График", icon: "chart" }, ...],
//     value: "chart",
//     onChange: (value) => { ... },
//     mono: false,                                 mono capitals (RU / EN switch)
//   })
//
// Keyboard: Tab enters the group on the selected option; the arrow keys,
// Home and End move the selection (the standard radio group pattern).

import { h } from "../dom.js";
import { icon } from "./marks.js";

/**
 * @param {{ label: string, options: { value: string, label: string | Node, icon?: string, title?: string }[],
 *           value: string, onChange: (value: string) => void, mono?: boolean, focusKey?: string }} config
 * @returns {HTMLElement}
 */
export function segmented(config) {
  const root = h("div", { class: ["seg", config.mono ? "seg--mono" : null], role: "radiogroup", "aria-label": config.label });
  const buttons = config.options.map((option) => {
    const selected = option.value === config.value;
    const button = h("button", {
      class: "seg__opt", type: "button", role: "radio",
      "aria-checked": selected ? "true" : "false",
      tabindex: selected ? "0" : "-1",
      "aria-label": option.title ?? null,
      dataset: { value: option.value, focusKey: config.focusKey ? `${config.focusKey}:${option.value}` : null },
    }, option.icon ? icon(option.icon, { size: 14 }) : null, option.label);
    button.addEventListener("click", () => select(option.value, false));
    return button;
  });

  function select(value, focus) {
    for (const button of buttons) {
      const on = button.dataset.value === value;
      button.setAttribute("aria-checked", on ? "true" : "false");
      button.tabIndex = on ? 0 : -1;
      if (on && focus) button.focus();
    }
    if (value !== config.value) {
      config.value = value;
      config.onChange(value);
    }
  }

  root.addEventListener("keydown", (event) => {
    const index = buttons.indexOf(document.activeElement);
    if (index < 0) return;
    let next = null;
    if (event.key === "ArrowRight" || event.key === "ArrowDown") next = (index + 1) % buttons.length;
    else if (event.key === "ArrowLeft" || event.key === "ArrowUp") next = (index - 1 + buttons.length) % buttons.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = buttons.length - 1;
    if (next === null) return;
    event.preventDefault();
    select(buttons[next].dataset.value, true);
  });

  root.append(...buttons);
  return root;
}
