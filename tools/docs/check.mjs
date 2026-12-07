// Check the documentation: the sources in docs/src and the site rendered from them.
//
//   node tools/docs/check.mjs            errors fail the check (exit code 1); warnings are printed and pass
//   node tools/docs/check.mjs --strict   warnings fail the check too
//   node tools/docs/check.mjs --quiet    print problems only, no summary
//
// Nothing is written. The site is rendered in memory by the same code the build uses (lib/site.mjs),
// so the check cannot disagree with what `npm run docs` produces.
//
// What is checked
//   in the sources (reported as docs/src/page.md:line)
//     - front matter: required fields, an allowed status, a numeric order, an ISO date, unknown fields;
//     - relative links: a link to a file that is not there, or to an anchor that is not there, is an error;
//     - a link to a page of a known section that is not written yet is a warning, and all of them are listed;
//     - pages that belong to no section of docs/src/_nav.json;
//     - images that do not exist, or that are outside docs/src, or that come from another site;
//     - heading levels that jump (H2 → H4), an H1 inside the body, ids used twice;
//     - callouts: unknown kind, empty, never closed, indented, «verified» without a Windows build;
//     - raw HTML outside the short allow-list of lib/markdown.mjs (ALLOWED_HTML_NOTE): shown as text, an error;
//     - invisible and text-direction characters (U+200B…, U+202A…): shown as their codes, a warning;
//     - links and images in «summary»: shown as plain text, a warning;
//     - `flow`, `layers`, `answers` blocks with malformed lines; fences that never close.
//
// The build (build.mjs) runs the same checks and writes nothing while any error remains;
// this script adds the full list of warnings and of links to pages not written yet, and --strict.
//   in the generated site (reported as docs/site/page.html:line)
//     - anything that would be loaded from outside the site folder: an error, whatever the element;
//     - anything the Content-Security-Policy would block: style attributes, <style>, inline scripts,
//       inline event handlers, frames, objects, media, forms, data: addresses;
//     - every local reference (stylesheet, script, image, font, link) resolves to a file the build produces,
//       and every anchor to an id that exists on the target page; ids are unique on a page;
//     - external links carry rel="noopener noreferrer";
//     - every page is linked from the navigation column;
//     - stylesheets: no @import, url() only to files of the site; scripts: no network API, no address;
//     - the search index is pure data, lists every page, and every result leads to an existing id.

import process from 'node:process';

import { loadSite, renderSite, formatProblem, CONTENT_SECURITY_POLICY } from './lib/site.mjs';
import { auditSite } from './lib/audit.mjs';

function parseArgs(argv) {
  const options = { strict: false, quiet: false };
  for (const arg of argv) {
    if (arg === '--strict') options.strict = true;
    else if (arg === '--quiet') options.quiet = true;
    else throw new Error(`Unknown argument: ${arg}`);
  }
  return options;
}

function byPlace(a, b) {
  return a.file.localeCompare(b.file, 'en') || (a.line ?? 0) - (b.line ?? 0) || a.code.localeCompare(b.code, 'en');
}

function plural(n, one, many) {
  return `${n} ${n === 1 ? one : many}`;
}

function main() {
  const options = parseArgs(process.argv.slice(2));
  const log = (line = '') => { if (!options.quiet) console.log(line); };

  const site = loadSite();
  const { files, problems: sourceProblems, notWritten } = renderSite(site);
  const { problems: siteProblems, stats } = auditSite(site, files, { policy: CONTENT_SECURITY_POLICY });

  const problems = [...sourceProblems, ...siteProblems];
  const errors = problems.filter((p) => p.level === 'error').sort(byPlace);
  const warnings = problems.filter((p) => p.level === 'warning').sort(byPlace);

  log(`RADAR-13 docs check: ${plural(site.pages.length, 'page', 'pages')}, ${plural(files.size, 'file', 'files')} in the rendered site`);
  log(`  sources: front matter, statuses, links, anchors, images, headings, ids, callouts, diagrams of ${plural(site.pages.length, 'page', 'pages')}`);
  log(`  site: ${stats.tags} tags on ${plural(stats.htmlPages, 'page', 'pages')}; ${stats.internalLinks} internal links, ${stats.externalLinks} external links, ` +
    `${stats.resources} file references; ${plural(stats.stylesheets, 'stylesheet', 'stylesheets')}, ${plural(stats.scripts, 'script', 'scripts')}; ` +
    `search index: ${plural(stats.searchPages, 'page', 'pages')}, ${stats.searchBlocks} entries`);

  if (errors.length) {
    console.error(`\nerrors (${errors.length}):`);
    for (const p of errors) console.error(`  ${formatProblem(p)}`);
  }
  if (warnings.length) {
    console.warn(`\nwarnings (${warnings.length}):`);
    for (const p of warnings) console.warn(`  ${formatProblem(p)}`);
  }

  // Links to pages that are planned but not written: the text is shown, marked as «not written yet», and listed here.
  if (notWritten.length) {
    const byTarget = new Map();
    for (const link of notWritten) {
      if (!byTarget.has(link.target)) byTarget.set(link.target, []);
      byTarget.get(link.target).push(link);
    }
    console.warn(`\nwarnings: pages not written yet (${plural(notWritten.length, 'link', 'links')} to ${plural(byTarget.size, 'page', 'pages')}):`);
    for (const target of [...byTarget.keys()].sort((a, b) => a.localeCompare(b, 'en'))) {
      console.warn(`  ${target}`);
      for (const link of byTarget.get(target)) {
        console.warn(`      linked from ${link.line ? `${link.from}:${link.line}` : link.from}, link text: ${link.text}`);
      }
    }
  }

  const warningCount = warnings.length + notWritten.length;
  const failed = errors.length > 0 || (options.strict && warningCount > 0);
  const verdict = `${plural(errors.length, 'error', 'errors')}, ${plural(warningCount, 'warning', 'warnings')}`;
  if (failed) {
    console.error(`\nFAILED: ${verdict}${errors.length === 0 ? ' (--strict: warnings fail the check)' : ''}`);
    process.exitCode = 1;
  } else {
    log(`\nOK: ${verdict}`);
  }
}

try {
  main();
} catch (error) {
  console.error(`docs check failed: ${error.message}`);
  process.exitCode = 2;
}
