// Accumulate observed frame intervals, including time spent waiting for software rendering.
export function frameMeter(renderer) {
  if (new URLSearchParams(location.search).get('debug') !== '1') return null;
  const output = document.createElement('output');
  output.id = 'render-counters';
  document.body.append(output);
  let since = 0, frames = 0;
  return (now, quality = 'High') => {
    if (!since) { since=now; return; }
    frames++;
    if (now - since < 500) return;
    const ms = (now - since) / frames;
    const { render, memory, programs } = renderer.info;
    output.textContent = `${(1000 / ms).toFixed(1)} fps · ${ms.toFixed(1)} ms · ${render.calls} calls · ${render.triangles} triangles · ${memory.textures} textures · ${programs.length} programs · ${quality}`;
    since = now;
    frames = 0;
  };
}
