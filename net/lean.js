// The engine has a browser build five versions of each drawing program and draws with one. The four spare ones are for scenes
// with baked light (they lack DISABLE_LIGHTMAP), of which this game has none, and they are the slow ones: up to half a second
// each, during which the picture stands still. So those become the smallest program there is.
(() => {
	const G = self.WebGL2RenderingContext;
	if (!G) return;
	const P = G.prototype, make = P.createShader, source = P.shaderSource, kind = new WeakMap();
	P.createShader = function (type) { const s = make.call(this, type); if (s) kind.set(s, type); return s; };
	P.shaderSource = function (s, text) {
		const head = text.slice(0, 1500);
		if (head.includes('#define USE_RADIANCE_MAP\n') && !head.includes('#define DISABLE_LIGHTMAP\n')) {
			text = '#version 300 es\n' + (kind.get(s) === G.VERTEX_SHADER ? 'void main() { gl_Position = vec4(2.0, 2.0, 2.0, 1.0); }' : 'precision mediump float; out vec4 c; void main() { c = vec4(0.0); }') + '\n//spare\n';
			self.rareSpare = (self.rareSpare || 0) + 1;
		}
		return source.call(this, s, text);
	};
})();
