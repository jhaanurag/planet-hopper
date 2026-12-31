// Friends in the browser's game: the page's side of scripts/web/friends.gd. Browsers find each other through public
// helpers (Trystero, Nostr relays) and then talk directly. Nothing is loaded before someone wants company.
const APP = 'rare-game-one-star-system-1';
let room = null, act = null, word = null, code = '', state = 'off', why = '';
let inbox = {}, gone = [], news = [];

const wanted = () => (location.hash.match(/^#with=([A-Za-z0-9]{8,24})$/) || [])[1] || '';

async function join(c) {
	if (room) return;
	code = c || [...crypto.getRandomValues(new Uint8Array(12))].map((x) => 'abcdefghjkmnpqrstuvwxyz23456789'[x % 31]).join('');
	state = 'joining';
	history.replaceState(null, '', '#with=' + code);
	try {
		const { joinRoom } = await import('./nostr/index.mjs');
		room = joinRoom({ appId: APP, identity: 'none', maxUsers: 8 }, code);
		act = room.makeAction('me');
		act.onMessage((data, { peerId }) => { if (typeof data === 'string' && data.length < 1500) inbox[peerId] = data; });
		word = room.makeAction('word'); // each of these counts, unlike where somebody is
		word.onMessage((data, { peerId }) => { if (typeof data === 'string' && data.length < 600 && news.length < 200) news.push([peerId, data]); });
		room.onPeerLeave(({ peerId }) => { delete inbox[peerId]; gone.push(peerId); });
		room.onError((e) => { why = String(e && (e.code || e.message) || e); console.log('friends:', why); });
		state = 'open';
	} catch (e) {
		room = null; state = 'failed'; why = String(e && e.message || e); console.log('friends:', why);
	}
}

window.rare = {
	tour: (location.hash.match(/^#tour=(\d+-\d+|at[\d,]+)$/) || ['', ''])[1],
	wanted,
	join: (c) => { join(c); },
	link: () => location.href.split('#')[0] + '#with=' + code,
	copy: () => { if (navigator.clipboard) navigator.clipboard.writeText(window.rare.link()).catch(() => {}); },
	send: (s) => { if (act && Object.keys(room.getPeers()).length) Promise.resolve(act.send(s)).catch(() => {}); },
	tell: (to, s) => { if (word && Object.keys(room.getPeers()).length) Promise.resolve(word.send(s, to ? { target: to } : undefined)).catch(() => {}); },
	poll: () => {
		const out = JSON.stringify({ state, why, peers: room ? Object.keys(room.getPeers()).length : 0, inbox, gone, news });
		inbox = {}; gone = []; news = [];
		return out;
	},
};
