import { extText, h, s, renderIfChanged, mount } from "../dom.js";
import { DEFAULT_PREFERENCES, preferences, savePreferences } from "../preferences.js";
import { UI_VERSION } from "../transport/index.js";
import { icon } from "../components/marks.js";
import { segmented } from "../components/segmented.js";
import { languageSwitch } from "../components/language.js";
import { enterView } from "../motion.js";
import { activeMutes, createMuteRequests } from "../security-mutes.js";
import { fileNameOf, fmtMoment } from "../format.js";
import { toast } from "../components/toast.js";

function radar(t, clicks, onClick) {
  const mode = Math.floor(clicks / 13) % 3;
  const dots = Array.from({ length: 13 }, (_, index) => {
    const angle = index * Math.PI * 2 / 13 - Math.PI / 2;
    const radius = index % 3 === 0 ? 24 : 38;
    return s("circle", { cx: 60 + Math.cos(angle) * radius, cy: 60 + Math.sin(angle) * radius, r: index % 3 === 0 ? 2.8 : 1.8 });
  });
  return h("button", { type: "button", class: ["orbit-radar", clicks > 0 ? "has-sweep" : null, `orbit-radar--${mode}`],
    "aria-label": t(mode === 1 ? "settings.constellation" : mode === 2 ? "settings.satellite" : "settings.radar"),
    dataset: { focusKey: "about-radar", orbit: mode }, on: { click: onClick } },
  s("svg", { viewBox: "0 0 120 120", width: 160, height: 160, "aria-hidden": "true", focusable: "false" },
    s("g", { class: "orbit-radar__grid" }, ...[16, 32, 48].map((r) => s("circle", { cx: 60, cy: 60, r })), s("path", { d: "M60 8v104M8 60h104" })),
    s("g", { class: "orbit-radar__sweep" }, s("path", { d: "M60 60 94 26A48 48 0 0 0 60 12Z" })),
    mode === 1 ? s("g", { class: "orbit-radar__stars" }, dots) : null,
    mode === 2 ? s("g", { class: "orbit-radar__satellite", transform: "translate(27 27) scale(3.3)" }, s("use", { href: "#i-satellite" })) : null,
    s("circle", { class: "orbit-radar__center", cx: 60, cy: 60, r: 4 })),
  h("span", { class: "orbit-radar__label", "aria-hidden": "true" }, mode === 0 ? "13" : t(mode === 1 ? "settings.constellation" : "settings.satellite")));
}

export function createView(container, app) {
  const host = h("div", { class: "settings-host" });
  mount(container, host);
  let tab = "appearance";
  let clicks = 0;
  let last;
  let mutesOpen = false;
  const muteRequests = createMuteRequests({ client: app.client, onResult: (result) => {
    if (last) toast(last.t(`security.mute.${result}`), { state: ["saved", "removed"].includes(result) ? "live" : result === "unconfirmed" ? "unknown" : "problem" });
    if (result === "removed") queueMicrotask(() => host.querySelector('[data-focus-key="security-mutes"]')?.focus());
  } });
  function update(ctx) {
    last = ctx;
    const { t } = ctx;
    muteRequests.update(ctx.state, ctx.nowUtcMs);
    const mutes = activeMutes(ctx.state, ctx.nowUtcMs);
    const prefs = preferences();
    const soundEnabled = ctx.state?.host?.soundEnabled;
    const soundSupported = ctx.state?.transport?.kind === "bridge" && typeof soundEnabled === "boolean";
    const soundState = soundSupported ? String(soundEnabled) : ctx.state?.transport?.kind !== "bridge" ? "desktop" : ctx.state?.host ? "unavailable" : "loading";
    renderIfChanged(host, `${t.locale}|${tab}|${JSON.stringify(prefs)}|${soundState}|${clicks}|${ctx.state.securityMutesRevision}|${mutes.length}|${!!muteRequests.pending}`, () => {
      const row = (key, control) => h("div", { class: "settings-row" }, h("span", { class: "settings-row__label" }, t(`settings.${key}`)), control);
      const check = (name, key) => h("label", { class: "settings-row settings-toggle" },
        h("span", { class: "settings-row__label" }, t(`settings.${key}`)),
        h("input", { type: "checkbox", checked: prefs[name], dataset: { focusKey: `settings:${name}` },
          on: { change: (event) => savePreferences({ [name]: event.target.checked }) } }), h("span", { class: "settings-toggle__track", "aria-hidden": "true" }));
      const sound = () => !soundSupported ? null : h("div", { class: "settings-row" },
        h("label", { class: "settings-row__label", for: "settings-sound-toggle" }, t("settings.sound")),
        h("div", { class: "settings-sound-controls" },
          h("button", { type: "button", class: "btn btn--quiet", disabled: !soundEnabled,
            dataset: { focusKey: "settings-sound-preview" }, on: { click: () => app.client.ui("preview_sound") } }, t("settings.sound.preview")),
          h("label", { class: "settings-toggle settings-sound-toggle" },
            h("input", { id: "settings-sound-toggle", type: "checkbox", checked: soundEnabled,
              dataset: { focusKey: "settings:sound" }, on: { change: (event) => {
                const requested = event.target.checked;
                // The host confirms this setting only after it has been saved.
                event.target.checked = soundEnabled;
                app.client.ui("set_sound", requested);
              } } }), h("span", { class: "settings-toggle__track", "aria-hidden": "true" }))));
      let content;
      if (tab === "appearance") content = h("section", { class: "settings-card", "aria-label": t("settings.appearance") },
        row("theme", segmented({ label: t("settings.theme"), value: prefs.theme, focusKey: "settings-theme", options: [
          { value: "light", label: t("settings.theme.light"), icon: "screen" },
          { value: "space", label: t("settings.theme.space"), icon: "spark" },
        ], onChange: (theme) => savePreferences({ theme }) })),
        row("language", languageSwitch({ t, focusKey: "settings-language", onChange: app.chooseLocale })),
        row("density", segmented({ label: t("settings.density"), value: prefs.density, focusKey: "settings-density", options: ["comfortable", "compact"].map((value) => ({ value, label: t(`settings.${value}`) })), onChange: (density) => savePreferences({ density }) })),
        check("clock", "clock"), check("motion", "motion"));
      else if (tab === "notifications") content = h("section", { class: "settings-card", "aria-label": t("settings.notifications") },
        soundSupported ? sound() : h("p", { class: "settings-note", role: "status" }, icon("info", { size: 16 }),
          t(`settings.sound.${soundState}`)),
        h("details", { class: "security-mutes", open: mutesOpen, on: { toggle: (event) => { mutesOpen = event.currentTarget.open; } } },
          h("summary", { dataset: { focusKey: "security-mutes" } }, t("security.mute.title"), ` · ${mutes.length}`),
          h("div", { class: "security-mutes__body" }, h("p", { class: "security-mutes__note" }, t("security.mute.note")),
            ctx.state.securityMutes === null || ctx.state.securityMutesError === "not_available"
              ? h("p", { class: "security-mutes__note" }, t("security.mute.not_available"))
              : mutes.length === 0 ? h("p", { class: "security-mutes__note" }, t("security.mute.empty"))
                : h("ul", { class: "security-mutes__list" }, mutes.map((item) => h("li", null,
                  h("div", { class: "security-mutes__file" }, extText(fileNameOf(item.path), { t, max: 56 }),
                    h("small", { title: item.path }, t(`security.kind.${item.kind}`)),
                    h("small", { class: "tok" }, `${item.sha256.slice(0, 12)}… · ${fmtMoment(item.expires_utc_ms, ctx.nowUtcMs)}`)),
                  h("button", { type: "button", class: "btn btn--quiet btn--sm", disabled: !!muteRequests.pending,
                    dataset: { focusKey: `security-unmute:${item.kind}:${item.sha256}:${item.path}` }, on: { click: (event) => {
                      if (muteRequests.remove(item, ctx.state)) event.currentTarget.disabled = true;
                    } } }, t("security.mute.remove"))))))));
      else if (tab === "advanced") content = h("section", { class: "settings-card", "aria-label": t("settings.advanced") },
        check("hashes", "hashes"),
        row("period", segmented({ label: t("settings.period"), value: String(prefs.graphMinutes), focusKey: "settings-period", options: [15, 30, 60].map((n) => ({ value: String(n), label: t("overview.act.window", { minutes: n }) })), onChange: (value) => savePreferences({ graphMinutes: Number(value) }) })),
        check("graphDetails", "details"),
        h("div", { class: "settings-card__foot" }, h("button", { type: "button", class: "btn btn--quiet", dataset: { focusKey: "settings-reset" }, on: { click: () => savePreferences(DEFAULT_PREFERENCES) } }, t("settings.reset"))));
      else content = h("section", { class: "settings-card settings-about", "aria-label": t("settings.about") },
        radar(t, clicks, () => { clicks = (clicks + 1) % 39; update(last); }),
        h("h2", null, "RADAR-13"), h("span", { class: "settings-version" }, UI_VERSION), h("p", null, t("settings.description")),
        h("p", { class: "settings-developer" }, t("settings.developed"), " ", h("b", null, "Vektor T13")),
        h("div", { class: "settings-websites", "aria-label": t("settings.websites") }, ["anti.bot", "antidetect.com", "detect.expert"].map((site) => h("a", {
          href: "#", class: "settings-website", dataset: { focusKey: `website:${site}` },
          on: { click: (event) => { event.preventDefault(); app.client.ui("open_website", site); } },
        }, site, icon("arrow", { size: 14 })))),
        h("div", { class: "orbit-gallery", "aria-label": t("settings.icons") },
          ["radar", "process", "service", "portable", "driver", "shield", "journal", "net", "clipboard", "keyboard", "mic", "cam", "remote"].map((name) => h("span", { class: "orbit-gallery__icon", "aria-hidden": "true" }, icon(name, { size: 24 })))),
        h("p", { class: "settings-about__caption" }, t("settings.icons")));
      return h("div", { class: "settings" }, h("header", { class: "settings-head" }, icon("settings", { size: 24 }), h("h1", null, t("settings.title"))),
        segmented({ label: t("settings.title"), value: tab, focusKey: "settings-tab", options: ["appearance", "notifications", "advanced", "about"].map((value) => ({ value, label: t(`settings.${value}`), icon: value === "appearance" ? "screen" : value === "advanced" ? "sliders" : "info" })), onChange: (value) => {
          tab = value;
          update(last);
          enterView(host.querySelector(".settings-card"));
        } }),
        content);
    });
  }
  return { update, destroy: () => mount(container) };
}
