import { createBoundedCache, toJson, unreachable } from "../primitives.mjs";
import { signRoomAuth } from "../crypto.mjs";
import { isValidSignalPeerId } from "../signal-handler.mjs";
import { createTokenBucketLimiter } from "../signed-record.mjs";
import { cmpStr, entries, fromEntries, keys, peerDisconnectedErr, resetTimer, unrefTimer } from "../utils.mjs";
import { isPeerUsable } from "./crypto-frame.mjs";
import { computeShortestPathRoutes, computeTargetNeighbors, deriveMaxHops, hashRingKey, isExcludedPeer } from "./topology.mjs";

// src/scale/routing.ts
const maxDiscoveredCandidates = 512;
const maxLocalRequiredPeers = 2048;
const maxIsolatedFallbackMultiplier = 4;
const defaultIsolatedDialGraceMs = 1500;
const defaultBootstrapSettleMs = 1e3;
const defaultRingDialWindowMs = 2e3;
const defaultRequiredPeerIdleTtlMs = 6e4;
const defaultQuarantineTtlMs = 3e4;
const startTimer = (ms, fn) => {
	const timer = setTimeout(fn, ms);
	unrefTimer(timer);
	return timer;
};
const replaceTimer = (prev, next) => {
	if (prev && prev !== next) resetTimer(prev);
};
const getPeerGrace = (state) => state && state.phase !== "direct" ? state.grace : null;
const getBootstrapTimer = (state) => state.phase === "grace" || state.phase === "settling" ? state.timer : null;
const createOverlayRouter = ({ appId, password, maxDirectPeers, unreachableGraceMs, requiredPeerIdleTtlMs = defaultRequiredPeerIdleTtlMs, quarantineTtlMs = defaultQuarantineTtlMs, bootstrapSettleMs = defaultBootstrapSettleMs, descriptors, isDestroyed, getSelfId, getLocalUserId, getRoomId, getDirectPeer, isDirectPeer, getDirectPeerIds, getDirectPeerCount, isPeerBanned, createVirtualTransport, onVirtualTransportDetached, onVirtualPeerJoin, onVirtualPeerLeave, onVirtualPeerReady }) => {
	const { getDescriptor, getKnownRoster, hasConvergedComponent } = descriptors;
	const maxBridgePeerDegree = maxDirectPeers * 2;
	const peers = /* @__PURE__ */ new Map();
	const virtualTransportsView = /* @__PURE__ */ new Map();
	const everConfirmedNeighbors = /* @__PURE__ */ new Map();
	const discoveredCandidates = createBoundedCache(maxDiscoveredCandidates);
	const quarantinedPeers = createBoundedCache(maxDiscoveredCandidates);
	const directRequirements = /* @__PURE__ */ new Map();
	const ringDials = /* @__PURE__ */ new Map();
	const connectLimiter = createTokenBucketLimiter(.5, 2, 512);
	let lifecycle = "active";
	let bootstrap = { phase: "idle" };
	let saltState = { phase: "plain" };
	let targetsCache = null;
	let recomputeState = "idle";
	let notifyToken = null;
	let targetsChangedCallback = null;
	let routes = {};
	let topologyVersion = 0;
	const isClosed = () => lifecycle === "closed" || isDestroyed();
	const transitionPeer = (peerId, next) => {
		replaceTimer(getPeerGrace(peers.get(peerId)), getPeerGrace(next));
		if (next?.phase === "active") virtualTransportsView.set(peerId, next.transport);
		else virtualTransportsView.delete(peerId);
		if (next) peers.set(peerId, next);
		else peers.delete(peerId);
	};
	const clearPeerGrace = (peerId, state) => {
		if (state.grace !== null) transitionPeer(peerId, {
			...state,
			grace: null
		});
	};
	const transitionBootstrap = (next) => {
		const prev = bootstrap;
		replaceTimer(getBootstrapTimer(prev), getBootstrapTimer(next));
		bootstrap = next;
		if (prev.phase === "converged" !== (next.phase === "converged")) topologyVersion++;
	};
	const transitionRingDial = (peerId, next) => {
		const prev = ringDials.get(peerId);
		replaceTimer(prev?.phase === "dialing" ? prev.timer : null, next?.phase === "dialing" ? next.timer : null);
		if (next) ringDials.set(peerId, next);
		else ringDials.delete(peerId);
	};
	const clearRingDials = (stalledOnly = false) => {
		for (const [id, entry] of ringDials) if (!stalledOnly || entry.phase === "stalled") transitionRingDial(id, null);
	};
	const armBootstrap = (phase, ms, resolveNext) => {
		const finish = () => transitionBootstrap({ phase: resolveNext() });
		if (ms <= 0) {
			finish();
			return;
		}
		const timer = startTimer(ms, () => {
			if (!isClosed() && bootstrap.phase === phase && bootstrap.timer === timer) {
				finish();
				scheduleTargetsNotification();
			}
		});
		transitionBootstrap({
			phase,
			timer
		});
	};
	const syncBootstrap = () => {
		if (isClosed()) return;
		const { phase } = bootstrap;
		if (!getDirectPeerCount()) {
			if (!discoveredCandidates.size) {
				if (phase !== "idle") transitionBootstrap({ phase: "idle" });
			} else if (phase !== "grace" && phase !== "open") armBootstrap("grace", defaultIsolatedDialGraceMs, () => "open");
			return;
		}
		if (phase === "converged") return;
		if (hasConvergedComponent()) transitionBootstrap({ phase: "converged" });
		else if (phase !== "settling" && phase !== "partial") armBootstrap("settling", bootstrapSettleMs, () => hasConvergedComponent() ? "converged" : "partial");
	};
	const getRoomSalt = () => {
		const roomId = getRoomId();
		if (saltState.phase === "ready" && saltState.roomId === roomId) return toJson([
			appId,
			roomId,
			saltState.salt
		]);
		return appId || roomId ? toJson([appId, roomId]) : "";
	};
	const refreshPasswordSalt = () => {
		if (!password || isClosed()) {
			saltState = { phase: "plain" };
			return;
		}
		const token = Symbol();
		const roomId = getRoomId();
		saltState = {
			phase: "deriving",
			token,
			roomId
		};
		const settle = (salt) => {
			if (isClosed() || saltState.phase !== "deriving" || saltState.token !== token || getRoomId() !== roomId) return;
			if (salt) {
				saltState = {
					phase: "ready",
					roomId,
					salt
				};
				recomputeTopologyAndRoutes();
			} else {
				saltState = {
					phase: "failed",
					roomId
				};
				scheduleTargetsNotification();
			}
		};
		signRoomAuth(password, appId, roomId, "@topology", 0).then(settle, () => settle());
	};
	const isPeerQuarantined = (peerId, now = Date.now()) => {
		const expiresAt = quarantinedPeers.get(peerId);
		if (expiresAt === void 0) return false;
		if (now > expiresAt) {
			quarantinedPeers.delete(peerId);
			topologyVersion++;
			return false;
		}
		return true;
	};
	const isValidRemotePeer = (peerId) => !isClosed() && isValidSignalPeerId(peerId) && peerId !== getSelfId();
	const isBlocked = (peerId) => isPeerBanned(peerId) || isPeerQuarantined(peerId);
	const isAllowedTargetPeer = (peerId) => isValidRemotePeer(peerId) && !isBlocked(peerId);
	const clearPeerPolicy = (peerId) => {
		directRequirements.delete(peerId);
		discoveredCandidates.delete(peerId);
		transitionRingDial(peerId, null);
		topologyVersion++;
		if (!discoveredCandidates.size) syncBootstrap();
	};
	const quarantinePeer = (peerId) => {
		if (quarantineTtlMs <= 0 || !isValidRemotePeer(peerId)) return;
		quarantinedPeers.set(peerId, Date.now() + quarantineTtlMs);
		clearPeerPolicy(peerId);
	};
	const clearQuarantined = (peerId) => {
		if (quarantinedPeers.delete(peerId)) topologyVersion++;
	};
	const getLiveRequirement = (peerId, now) => {
		const req = directRequirements.get(peerId);
		if (req && req.phase !== "pinned" && now > req.expiresAt) {
			directRequirements.delete(peerId);
			if (req.phase === "leased") topologyVersion++;
			return;
		}
		return req;
	};
	const pruneExpiredRequiredPeers = (now) => {
		for (const id of directRequirements.keys()) getLiveRequirement(id, now);
	};
	const setRequirement = (peerId, req) => {
		directRequirements.delete(peerId);
		directRequirements.set(peerId, req);
	};
	const isRequiredForDirection = (peerId, direction) => {
		const req = getLiveRequirement(peerId, Date.now());
		return Boolean(req && (req.phase !== "reserved" || direction !== "outbound"));
	};
	const getActiveRequiredPeers = (now = Date.now()) => {
		const out = /* @__PURE__ */ new Set();
		for (const id of directRequirements.keys()) {
			const req = getLiveRequirement(id, now);
			if (req && req.phase !== "reserved" && isAllowedTargetPeer(id)) out.add(id);
		}
		return out;
	};
	const getMissingRequired = (required) => [...required].filter((id) => !isDirectPeer(id));
	const capRoster = (base) => {
		if (base.size <= maxDirectPeers + 1) return base;
		const selfId = getSelfId();
		const maxSlots = Math.max(1, Math.floor(maxDirectPeers / 3));
		const byUser = /* @__PURE__ */ new Map();
		for (const id of base) {
			const uid = (id === selfId ? getLocalUserId?.() : void 0) ?? getDescriptor(id)?.userId;
			if (uid) {
				const list = byUser.get(uid) ?? [];
				list.push(id);
				byUser.set(uid, list);
			}
		}
		if (!byUser.size) return base;
		const filtered = new Set(base);
		for (const userPeers of byUser.values()) if (userPeers.length > maxSlots && base.size - userPeers.length > maxDirectPeers) {
			for (const id of userPeers.sort().slice(maxSlots)) if (id !== selfId) filtered.delete(id);
		}
		return filtered;
	};
	const computeEffectiveTargets = () => {
		const now = Date.now();
		pruneExpiredRequiredPeers(now);
		if (quarantinedPeers.size) for (const id of quarantinedPeers.keys()) isPeerQuarantined(id, now);
		syncBootstrap();
		const selfId = getSelfId();
		if (!selfId) return getActiveRequiredPeers(now);
		if (targetsCache?.version === topologyVersion) return targetsCache.targets;
		const knownRoster = getKnownRoster();
		const includeDiscovered = bootstrap.phase !== "converged";
		const rawRoster = includeDiscovered || quarantinedPeers.size ? new Set([...knownRoster, ...includeDiscovered ? discoveredCandidates.keys() : []].filter((id) => id === selfId || !isPeerBanned(id) && !quarantinedPeers.has(id))) : knownRoster;
		const targets = computeTargetNeighbors(selfId, capRoster(rawRoster), maxDirectPeers, getRoomSalt());
		for (const reqId of getActiveRequiredPeers(now)) targets.add(reqId);
		targetsCache = {
			version: topologyVersion,
			targets
		};
		return targets;
	};
	const getKnownDegree = (peerId) => getDescriptor(peerId)?.neighbors.length ?? 0;
	const getDialPriorityTier = (peerId, selfId) => {
		const deg = getKnownDegree(peerId);
		return deg >= maxBridgePeerDegree ? 2 : selfId && peerId < selfId && routes[peerId] && deg >= maxDirectPeers ? 1 : 0;
	};
	const selectDialTargets = () => {
		syncBootstrap();
		const required = getActiveRequiredPeers();
		const out = getMissingRequired(required);
		const directCount = getDirectPeerCount();
		if (directCount >= maxDirectPeers || saltState.phase === "deriving" || bootstrap.phase === "settling") return out;
		const candidates = /* @__PURE__ */ new Set();
		const addCandidate = (id) => {
			if (candidates.has(id) || isDirectPeer(id) || required.has(id) || !isAllowedTargetPeer(id)) return false;
			candidates.add(id);
			return true;
		};
		for (const id of computeEffectiveTargets()) addCandidate(id);
		if (bootstrap.phase === "open") {
			let added = 0;
			for (const id of discoveredCandidates.keys()) if (addCandidate(id) && ++added >= maxDirectPeers * maxIsolatedFallbackMultiplier) break;
		}
		let inFlight = 0;
		for (const [id, entry] of ringDials) if (isDirectPeer(id) || !isAllowedTargetPeer(id)) transitionRingDial(id, null);
		else if (entry.phase === "dialing") inFlight++;
		else if (!candidates.has(id) || getKnownDegree(id) < entry.knownDeg) transitionRingDial(id, null);
		const slots = maxDirectPeers - directCount - inFlight;
		if (slots <= 0) return out;
		const selfId = getSelfId();
		const untried = [...candidates].filter((id) => !ringDials.has(id)).sort((a, b) => getDialPriorityTier(a, selfId) - getDialPriorityTier(b, selfId));
		for (const id of untried.slice(0, slots)) {
			const timer = startTimer(defaultRingDialWindowMs, () => {
				const cur = ringDials.get(id);
				if (!isClosed() && cur?.phase === "dialing" && cur.timer === timer) {
					transitionRingDial(id, {
						phase: "stalled",
						knownDeg: getKnownDegree(id)
					});
					scheduleTargetsNotification();
				}
			});
			transitionRingDial(id, {
				phase: "dialing",
				timer
			});
			out.push(id);
		}
		return out;
	};
	function scheduleTargetsNotification() {
		if (notifyToken || isClosed() || !targetsChangedCallback) return;
		const token = notifyToken = Symbol();
		queueMicrotask(() => {
			if (notifyToken !== token) return;
			notifyToken = null;
			if (!isClosed() && targetsChangedCallback) {
				const missing = selectDialTargets();
				if (missing.length) targetsChangedCallback(missing);
			}
		});
	}
	const recordDiscovered = (peerId) => {
		if (getKnownRoster().has(peerId) || discoveredCandidates.has(peerId)) return false;
		discoveredCandidates.set(peerId, true);
		if (bootstrap.phase !== "converged") topologyVersion++;
		syncBootstrap();
		return true;
	};
	const evictRequirementSlotIfFull = () => {
		if (directRequirements.size < maxLocalRequiredPeers) return;
		let oldestLeased;
		for (const [candidate, req] of directRequirements) {
			if (req.phase === "reserved") {
				directRequirements.delete(candidate);
				return;
			}
			if (req.phase === "leased") oldestLeased ??= candidate;
		}
		if (oldestLeased !== void 0) {
			directRequirements.delete(oldestLeased);
			topologyVersion++;
		}
	};
	const requireDirectPeer = (peerId, mode = "dial") => {
		if (!isAllowedTargetPeer(peerId)) return;
		const now = Date.now();
		pruneExpiredRequiredPeers(now);
		const existing = directRequirements.get(peerId);
		const isReserve = mode === "reserve";
		if (existing?.phase !== "pinned" && !(isReserve && existing?.phase === "leased")) {
			if (!existing) evictRequirementSlotIfFull();
			setRequirement(peerId, {
				phase: isReserve ? "reserved" : "leased",
				expiresAt: now + requiredPeerIdleTtlMs
			});
			if (!isReserve && existing?.phase !== "leased") topologyVersion++;
		}
		if (mode === "dial" && !isDirectPeer(peerId)) targetsChangedCallback?.([peerId]);
	};
	const setPeerMediaPinned = (peerId, pinned) => {
		if (!isValidRemotePeer(peerId)) return;
		const now = Date.now();
		pruneExpiredRequiredPeers(now);
		if (pinned === (directRequirements.get(peerId)?.phase === "pinned") || pinned && isBlocked(peerId)) return;
		setRequirement(peerId, pinned ? { phase: "pinned" } : {
			phase: "leased",
			expiresAt: now + requiredPeerIdleTtlMs
		});
		topologyVersion++;
	};
	const acceptMediaConnectRequest = (fromPeerId) => {
		if (!isAllowedTargetPeer(fromPeerId) || descriptors.hasLeft(fromPeerId)) return false;
		if (isDirectPeer(fromPeerId)) return true;
		if (!getKnownRoster().has(fromPeerId) && !descriptors.hasDescriptor(fromPeerId)) return false;
		const activeRequired = getActiveRequiredPeers();
		if (!activeRequired.has(fromPeerId) && getDirectPeerCount() + getMissingRequired(activeRequired).length >= maxDirectPeers * 3) return false;
		if (!connectLimiter.consume(getDescriptor(fromPeerId)?.userId ?? fromPeerId)) return false;
		requireDirectPeer(fromPeerId, "dial");
		return true;
	};
	const clearCapacityRejected = () => {
		let cleared = false;
		for (const [id, rec] of peers) if (rec.phase === "rejected") {
			cleared = true;
			transitionPeer(id, routes[id] ? {
				phase: "awaiting",
				grace: null
			} : null);
		}
		return cleared;
	};
	const detachVirtualTransport = (peerId, transport) => {
		const curTransport = virtualTransportsView.get(peerId);
		if (!curTransport) {
			if (transport) onVirtualTransportDetached?.(peerId, transport);
			return;
		}
		if (transport && curTransport !== transport) return;
		transitionPeer(peerId, isDirectPeer(peerId) ? { phase: "direct" } : null);
		onVirtualTransportDetached?.(peerId, curTransport);
	};
	const promoteToDirect = (peerId) => {
		if (peers.get(peerId)?.phase === "direct") return;
		const prevTransport = virtualTransportsView.get(peerId);
		transitionPeer(peerId, { phase: "direct" });
		if (prevTransport) onVirtualTransportDetached?.(peerId, prevTransport);
	};
	const purgePeerRoutingState = (peerId) => {
		clearPeerPolicy(peerId);
		const prevTransport = virtualTransportsView.get(peerId);
		transitionPeer(peerId, null);
		everConfirmedNeighbors.delete(peerId);
		for (const set of everConfirmedNeighbors.values()) set.delete(peerId);
		prevTransport?.close?.();
	};
	const removeVirtualPeer = (peerId, reason, purge = false) => {
		const transport = virtualTransportsView.get(peerId);
		transitionPeer(peerId, null);
		const hadRejected = transport ? clearCapacityRejected() : false;
		transport?.close?.();
		if (purge) {
			descriptors.purgePeer(peerId);
			purgePeerRoutingState(peerId);
		}
		if (transport) {
			onVirtualPeerLeave(peerId, reason);
			if (hadRejected && !isClosed()) recomputeTopologyAndRoutes();
		}
	};
	const onDirectPeerAdded = (peerId) => {
		transitionRingDial(peerId, null);
		promoteToDirect(peerId);
		recomputeTopologyAndRoutes();
	};
	const onDirectPeerRemoved = (peerId) => {
		descriptors.purgePeer(peerId);
		clearCapacityRejected();
		clearRingDials(true);
		purgePeerRoutingState(peerId);
		recomputeTopologyAndRoutes();
	};
	const currentMaxHops = () => deriveMaxHops(Math.max(getKnownRoster().size, descriptors.getDescriptorCount(), getDirectPeerCount() + 1), maxDirectPeers);
	const resolveHealthyNextHopId = (destPeerId, excludePeerIds) => {
		const isUsable = (id) => !isExcludedPeer(id, excludePeerIds) && isPeerUsable(getDirectPeer(id));
		if (isUsable(destPeerId)) return destPeerId;
		const nextHop = routes[destPeerId]?.nextHop;
		if (nextHop && isUsable(nextHop)) return nextHop;
		const usableDirects = [...getDirectPeerIds()].filter(isUsable);
		if (!usableDirects.length) return;
		const selfId = getSelfId();
		const adjacency = descriptors.getAdjacency();
		const maxHops = currentMaxHops();
		const find = (allowRelaxed) => computeShortestPathRoutes(selfId, adjacency, usableDirects, maxHops, excludePeerIds, allowRelaxed)[destPeerId]?.nextHop;
		return find() ?? (excludePeerIds !== void 0 ? find(true) : void 0);
	};
	const admitVirtualPeer = (peerId) => {
		const vTransport = createVirtualTransport(peerId);
		transitionPeer(peerId, {
			phase: "active",
			transport: vTransport,
			grace: null
		});
		const accepted = onVirtualPeerJoin(peerId, vTransport);
		const cur = peers.get(peerId);
		const stillSame = cur?.phase === "active" && cur.transport === vTransport;
		if (accepted === false) {
			if (!isClosed() && !isDirectPeer(peerId) && !isBlocked(peerId) && (stillSame || !cur)) transitionPeer(peerId, {
				phase: "rejected",
				grace: null
			});
			else if (stillSame) transitionPeer(peerId, null);
			if (stillSame) vTransport.close?.();
			return false;
		}
		return stillSame || isDirectPeer(peerId);
	};
	const ensureOriginVirtualPeer = (origin, fromPeerId) => {
		if (!isAllowedTargetPeer(origin)) return false;
		if (isDirectPeer(origin)) return true;
		const cur = peers.get(origin);
		if (cur?.phase === "rejected") return false;
		routes[origin] ??= {
			nextHop: fromPeerId,
			hops: 2
		};
		if (cur?.phase === "active") {
			clearPeerGrace(origin, cur);
			return true;
		}
		descriptors.addKnownPeer(origin);
		topologyVersion++;
		return admitVirtualPeer(origin);
	};
	const haveAllConfirmedNeighborsDropped = (peerId, selfId) => {
		const desc = getDescriptor(peerId);
		const confirmedSet = everConfirmedNeighbors.get(peerId);
		if (!desc?.neighbors.length || !confirmedSet?.size) return false;
		let anyDropped = false;
		return desc.neighbors.every((n) => {
			if (!confirmedSet.has(n)) return false;
			if (n === selfId) {
				if (!isDirectPeer(peerId)) {
					anyDropped = true;
					return true;
				}
				return false;
			}
			const nDesc = getDescriptor(n);
			if (nDesc && !nDesc.neighbors.includes(peerId)) {
				anyDropped = true;
				return true;
			}
			return !isDirectPeer(n) && !routes[n];
		}) && anyDropped;
	};
	const notifyVirtualReady = (peerId) => {
		if (getDescriptor(peerId)?.encPubKey) onVirtualPeerReady?.(peerId);
	};
	const runRecomputePass = () => {
		const selfId = getSelfId();
		topologyVersion++;
		descriptors.setLocalAdjacency(getDirectPeerIds());
		syncBootstrap();
		const adjacency = descriptors.getAdjacency();
		for (const [u, uNeighbors] of adjacency) for (const v of uNeighbors) if (adjacency.get(v)?.has(u)) {
			const set = everConfirmedNeighbors.get(u) ?? /* @__PURE__ */ new Set();
			set.add(v);
			everConfirmedNeighbors.set(u, set);
		}
		routes = computeShortestPathRoutes(selfId, adjacency, getDirectPeerIds(), currentMaxHops());
		for (const peerId of keys(routes)) {
			if (isClosed() || recomputeState === "dirty") return;
			if (peerId === selfId || isBlocked(peerId)) continue;
			if (isDirectPeer(peerId)) {
				promoteToDirect(peerId);
				continue;
			}
			const cur = peers.get(peerId);
			if (cur?.phase === "rejected") clearPeerGrace(peerId, cur);
			else if (cur?.phase === "active") {
				clearPeerGrace(peerId, cur);
				notifyVirtualReady(peerId);
			} else if (!descriptors.hasDescriptor(peerId)) {
				if (cur?.phase !== "awaiting" || cur.grace !== null) transitionPeer(peerId, {
					phase: "awaiting",
					grace: null
				});
			} else if (admitVirtualPeer(peerId) && !isClosed() && virtualTransportsView.has(peerId)) notifyVirtualReady(peerId);
		}
		for (const peerId of Array.from(peers.keys())) {
			if (isClosed()) return;
			if (peerId === selfId || isDirectPeer(peerId) || routes[peerId]) continue;
			const cur = peers.get(peerId);
			if (!cur) continue;
			if (haveAllConfirmedNeighborsDropped(peerId, selfId)) {
				const desc = getDescriptor(peerId);
				if (desc) descriptors.markLeft(peerId, desc.seq);
				removeVirtualPeer(peerId, peerDisconnectedErr, true);
			} else if (cur.phase === "direct") transitionPeer(peerId, null);
			else if (cur.grace === null) {
				const timer = startTimer(unreachableGraceMs, () => {
					const latest = peers.get(peerId);
					if (isClosed() || !latest || latest.phase === "direct" || latest.grace !== timer) return;
					transitionPeer(peerId, {
						...latest,
						grace: null
					});
					if (!isDirectPeer(peerId) && !routes[peerId]) removeVirtualPeer(peerId, peerDisconnectedErr);
				});
				transitionPeer(peerId, {
					...cur,
					grace: timer
				});
			}
		}
	};
	function recomputeTopologyAndRoutes() {
		if (isClosed()) return;
		if (recomputeState !== "idle") {
			recomputeState = "dirty";
			return;
		}
		try {
			do {
				recomputeState = "running";
				runRecomputePass();
			} while (recomputeState === "dirty" && !isClosed());
		} finally {
			recomputeState = "idle";
		}
		scheduleTargetsNotification();
	}
	const getComponentPeerIds = () => /* @__PURE__ */ new Set([...getDirectPeerIds(), ...keys(routes)]);
	const isDesignatedComponentBridge = (peerId, directCount) => {
		const selfId = getSelfId();
		if (directCount >= maxBridgePeerDegree || !selfId) return false;
		const wantLower = selfId < peerId;
		const bridgeSalt = toJson([
			getRoomSalt(),
			wantLower ? "bridge-lo" : "bridge-hi",
			peerId
		]);
		const selfKey = hashRingKey(bridgeSalt, selfId);
		let betterCount = 0;
		for (const id of getComponentPeerIds()) {
			if (!id || id === selfId || isBlocked(id) || (wantLower ? id >= peerId : id <= peerId) || getKnownDegree(id) >= maxBridgePeerDegree) continue;
			if (cmpStr(hashRingKey(bridgeSalt, id), selfKey) < 0 && ++betterCount >= 2) return false;
		}
		return true;
	};
	const clearRuntimeState = () => {
		notifyToken = null;
		targetsCache = null;
		transitionBootstrap({ phase: "idle" });
		clearRingDials();
		for (const [id, rec] of Array.from(peers)) {
			transitionPeer(id, null);
			if (rec.phase === "active") rec.transport.close?.();
		}
		routes = {};
		everConfirmedNeighbors.clear();
		quarantinedPeers.clear();
		directRequirements.clear();
	};
	refreshPasswordSalt();
	return {
		bumpTopologyVersion: () => {
			topologyVersion++;
		},
		currentMaxHops,
		isAllowedTargetPeer,
		getDiscoveredCandidateCount: () => discoveredCandidates.size,
		computeEffectiveTargets,
		getTargetNeighbors: () => new Set(computeEffectiveTargets()),
		setOnTargetsChanged: (cb) => {
			targetsChangedCallback = cb;
		},
		syncTargets: scheduleTargetsNotification,
		requireDirectPeer,
		setPeerMediaPinned,
		acceptMediaConnectRequest,
		notePeerDiscovered: (peerId) => {
			if (!isAllowedTargetPeer(peerId) || !recordDiscovered(peerId)) return false;
			if (bootstrap.phase !== "converged" && bootstrap.phase !== "settling") scheduleTargetsNotification();
			return true;
		},
		shouldConnectPeer: (peerId, direction) => {
			if (!isAllowedTargetPeer(peerId)) return false;
			if (isDirectPeer(peerId) || isRequiredForDirection(peerId, direction)) return true;
			if (direction !== "answer") recordDiscovered(peerId);
			const directCount = getDirectPeerCount();
			switch (direction) {
				case "answer": return directCount < maxBridgePeerDegree;
				case "outbound": {
					const targets = computeEffectiveTargets();
					if (targets.has(peerId) && directCount < maxDirectPeers || directCount === 0 && (!targets.size || bootstrap.phase === "open")) return true;
					return bootstrap.phase === "converged" && !routes[peerId] && !descriptors.hasLeft(peerId) && peers.get(peerId)?.phase !== "rejected" && isDesignatedComponentBridge(peerId, directCount);
				}
				case "inbound":
					if (directCount >= maxBridgePeerDegree) return false;
					if (directCount < maxDirectPeers || !routes[peerId]) return true;
					return computeEffectiveTargets().has(peerId) || bootstrap.phase === "settling" || saltState.phase === "deriving" || bootstrap.phase === "converged" && isDesignatedComponentBridge(peerId, directCount);
				default: return unreachable(direction);
			}
		},
		resolveHealthyNextHopId,
		getRoute: (peerId) => {
			const r = routes[peerId];
			return r ? { ...r } : void 0;
		},
		getRoutesCopy: () => fromEntries(entries(routes).map(([id, r]) => [id, { ...r }])),
		getReachablePeerIds: () => [...getComponentPeerIds()].filter((id) => resolveHealthyNextHopId(id)),
		virtualTransports: virtualTransportsView,
		detachVirtualTransport,
		onDirectPeerAdded,
		onDirectPeerRemoved,
		ensureOriginVirtualPeer,
		recomputeTopologyAndRoutes,
		removeVirtualPeer,
		quarantinePeer,
		clearQuarantined,
		isPeerQuarantined,
		resetForRoomIdChange: () => {
			if (isClosed()) return;
			clearRuntimeState();
			topologyVersion++;
			refreshPasswordSalt();
		},
		destroy: () => {
			if (lifecycle === "closed") return;
			lifecycle = "closed";
			saltState = { phase: "plain" };
			clearRuntimeState();
			discoveredCandidates.clear();
			connectLimiter.clear();
			targetsChangedCallback = null;
		}
	};
};

export { createOverlayRouter, defaultBootstrapSettleMs, defaultIsolatedDialGraceMs, defaultQuarantineTtlMs, defaultRequiredPeerIdleTtlMs, defaultRingDialWindowMs };