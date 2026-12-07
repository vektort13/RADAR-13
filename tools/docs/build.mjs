// Build the documentation site: docs/src/**/*.md (and the source specifications in docs/tz/) → docs/site/.
//
//   node tools/docs/build.mjs            build into docs/site
//   node tools/docs/build.mjs --out DIR  build somewhere else (the folder must be empty or made by this tool)
//   node tools/docs/build.mjs --quiet    print only problems
//
// The site is static, works when opened from disk (file://) and makes no network request.
// Conventions for authors: docs/src/dev/docs.md. Checks: tools/docs/check.mjs.
//
// Everything is rendered in memory first and then audited exactly as docs:check audits it
// (lib/audit.mjs: the policy, local references, anchors, the search index). The folder is written
// only when there is no error: a broken edit never replaces the last good site.

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';

import { loadSite, renderSite, writeSite, formatProblem, SITE_DIR, REPO_ROOT, SRC_IS_OVERRIDDEN, CONTENT_SECURITY_POLICY } from './lib/site.mjs';
import { auditSite } from './lib/audit.mjs';

function parseArgs(argv) {
  const options = { out: SITE_DIR, quiet: false, outGiven: false };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--out') {
      const value = argv[++i];
      if (!value) throw new Error('--out needs a folder');
      options.out = path.resolve(value);
      options.outGiven = true;
    } else if (argv[i] === '--quiet') options.quiet = true;
    else throw new Error(`Unknown argument: ${argv[i]}`);
  }
  // Another source folder (R13_DOCS_SRC) must never replace the real site.
  if (SRC_IS_OVERRIDDEN && !options.outGiven) {
    throw new Error('R13_DOCS_SRC is set: pass --out DIR, the real docs/site is not overwritten from another source');
  }
  return options;
}

function main() {
  const options = parseArgs(process.argv.slice(2));
  const started = Date.now();
  const log = (line) => { if (!options.quiet) console.log(line); };
  const where = path.relative(REPO_ROOT, options.out) || '.';

  const site = loadSite();
  const { files, problems: sourceProblems, notWritten } = renderSite(site);
  const { problems: siteProblems } = auditSite(site, files, { policy: CONTENT_SECURITY_POLICY, siteLabel: where.split(path.sep).join('/') });
  const problems = [...sourceProblems, ...siteProblems];
  const errors = problems.filter((p) => p.level === 'error');
  const warnings = problems.filter((p) => p.level === 'warning');

  log(`RADAR-13 docs: ${site.orderedPages.length} pages in ${site.shownSections.length} sections → ${where}`);
  for (const section of site.shownSections) {
    log(`  ${String(section.number).padStart(2)}  ${section.title.padEnd(16)} ${section.pages.length}`);
  }
  const hidden = site.sections.filter((s) => s.pages.length === 0).map((s) => s.id);
  if (hidden.length) log(`  empty sections, not shown: ${hidden.join(', ')}`);

  for (const p of warnings) console.warn(`warning: ${formatProblem(p)}`);
  for (const p of errors) console.error(`error: ${formatProblem(p)}`);
  if (errors.length) {
    const kept = fs.existsSync(path.join(options.out, 'index.html')) ? `; ${where} still holds the previous build` : '';
    console.error(`\nNothing was written: ${errors.length} error(s) must be fixed first${kept}.`);
    console.error('The same list with every warning: npm run docs:check');
    process.exitCode = 1;
    return;
  }

  const stats = writeSite(files, options.out);
  log(`  files: ${stats.total} (${stats.written} written, ${stats.unchanged} unchanged, ${stats.removed} removed) in ${Date.now() - started} ms`);
  if (notWritten.length) log(`  links to pages not written yet: ${notWritten.length} (listed by docs:check)`);
}

try {
  main();
} catch (error) {
  console.error(`docs build failed: ${error.message}`);
  process.exitCode = 2;
}
