import { test } from "node:test";
import assert from "node:assert/strict";
import { areaPath, curvePath, observedRuns, selectActivityWindow } from "../js/chart-series.js";

test("a selected period keeps the matching buckets, coverage and journal timeline", () => {
  const activity = { from_utc_ms: 0, bucket_ms: 60_000, buckets: Array.from({ length: 60 }, (_, n) => ({ n })), coverage: [{ source: "wfp" }], journal_start: 300_000 };
  for (const minutes of [15, 30, 60]) {
    const result = selectActivityWindow(activity, minutes);
    assert.equal(result.buckets.length, minutes);
    assert.equal(result.from_utc_ms, (60 - minutes) * 60_000);
    assert.equal(result.buckets[0].n, 60 - minutes);
    assert.equal(result.coverage, activity.coverage);
    assert.equal(result.journal_start, activity.journal_start);
  }
  assert.equal(activity.buckets.length, 60);
  assert.equal(selectActivityWindow(null), null);
});

test("unknown time splits the curve; known zeros and recorded partial counts remain", () => {
  const gaps = [null, "hard", null, "before", "soft", null, "narrowed", "partial", "stopped", null];
  const buckets = gaps.map((gap, index) => ({ gap, index, total: index % 2, future: index === 9 }));
  assert.deepEqual(observedRuns(buckets).map((run) => run.map((p) => p.index)), [[0], [2], [5, 6, 7]]);
});

test("curves preserve sample positions and stay between neighbouring measurements", () => {
  for (const values of [[0, 7, 0, 30, 5, 5, 1], [15, 0, 0, 1, 100, 2], [1, 2, 3, 4]]) {
    const points = values.map((y, x) => ({ x: x * 12, y }));
    const path = curvePath(points);
    const segments = [...path.matchAll(/C([\d.-]+) ([\d.-]+) ([\d.-]+) ([\d.-]+) ([\d.-]+) ([\d.-]+)/g)];
    assert.equal(segments.length, points.length - 1);
    for (const [i, segment] of segments.entries()) {
      const [, , c1y, , c2y, endX, endY] = segment.map(Number);
      assert.equal(endX, points[i + 1].x);
      assert.equal(endY, points[i + 1].y);
      for (let step = 0; step <= 100; step += 1) {
        const t = step / 100, u = 1 - t;
        const y = u ** 3 * points[i].y + 3 * u ** 2 * t * c1y + 3 * u * t ** 2 * c2y + t ** 3 * endY;
        assert.ok(y >= Math.min(points[i].y, endY) - .01 && y <= Math.max(points[i].y, endY) + .01, `overshoot at ${i}: ${y}`);
      }
    }
    assert.ok(areaPath(points, 120).endsWith("Z"));
  }
  assert.equal(curvePath([]), "");
  assert.equal(areaPath([{ x: 1, y: 2 }], 10), "");
});
