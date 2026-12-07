// Geometry for the activity graph. Counts stay unchanged; missing observations split the curve.

export function selectActivityWindow(activity, minutes = 60) {
  if (!activity) return null;
  const keep = Math.max(1, Math.ceil(minutes * 60_000 / activity.bucket_ms));
  const skip = Math.max(0, activity.buckets.length - keep);
  if (skip === 0) return activity;
  return { ...activity, from_utc_ms: activity.from_utc_ms + skip * activity.bucket_ms, buckets: activity.buckets.slice(skip) };
}

export function observedRuns(buckets) {
  const out = [];
  let current = [];
  for (const bucket of buckets) {
    const missing = bucket.future || ["before", "hard", "soft", "stopped"].includes(bucket.gap);
    if (missing) {
      if (current.length) out.push(current);
      current = [];
    } else current.push(bucket);
  }
  if (current.length) out.push(current);
  return out;
}

// Monotone cubic interpolation: passes through every sample and creates no peaks between them.
export function curvePath(points) {
  if (!points.length) return "";
  const point = (p) => `${p.x.toFixed(2)} ${p.y.toFixed(2)}`;
  if (points.length === 1) return `M${point(points[0])}`;
  const slope = points.slice(1).map((p, i) => (p.y - points[i].y) / (p.x - points[i].x));
  const tangent = points.map((_, i) => {
    if (i === 0) return slope[0];
    if (i === points.length - 1) return slope.at(-1);
    const a = slope[i - 1], b = slope[i];
    return a * b <= 0 ? 0 : 2 / (1 / a + 1 / b);
  });
  let path = `M${point(points[0])}`;
  for (let i = 1; i < points.length; i += 1) {
    const a = points[i - 1], b = points[i], step = (b.x - a.x) / 3;
    path += `C${point({ x: a.x + step, y: a.y + tangent[i - 1] * step })} ${point({ x: b.x - step, y: b.y - tangent[i] * step })} ${point(b)}`;
  }
  return path;
}

export function areaPath(points, baseline) {
  if (points.length < 2) return "";
  return `${curvePath(points)}L${points.at(-1).x.toFixed(2)} ${baseline.toFixed(2)}L${points[0].x.toFixed(2)} ${baseline.toFixed(2)}Z`;
}
