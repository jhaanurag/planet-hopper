import { decodeBytes, fromJson, unreachable } from "../primitives.mjs";
import { createEndpointIdentity, jwkToCompactPub } from "../identity.mjs";
import { all, isProtocolViolation, noOp, peerBannedErr, peerDisconnectedErr, peerLeftRoomErr } from "../utils.mjs";
import { canonicalLeaveHeader, isPeerUsable, packOverlayControl, signOverlayPayload, unpackOverlayFrame } from "./crypto-frame.mjs";
import { createOverlayDataPlane } from "./data-plane.mjs";
import { createDescriptorStore } from "./descriptors.mjs";
import { createOverlayRouter } from "./routing.mjs";
import { createOverlaySequencer } from "./seq.mjs";
import { defaultDescriptorTtlMs, defaultUnreachableGraceMs, normalizeTopologyConfig } from "./topology.mjs";

// src/scale/manager.ts
const emptyBytes = /*@__PURE__*/ new Uint8Array(0);
const maxBufferedPreDirectPeers = 256;
const maxBufferedPreDirectFramesPerPeer = 32;
const createNeighborSlots = () => {
	const slots = /* @__PURE__ */ new Map();
	const direct = /* @__PURE__ */ new Map();
	let buffered = 0;
	return {
		get: (id) => slots.get(id),
		entries: () => slots.entries(),
		directPeers: direct,
		bufferedCount: () => buffered,
		clear: () => {
			slots.clear();
			direct.clear();
			buffered = 0;
		},
		transition: (peerId, next) => {
			if (slots.get(peerId)?.phase === "buffered") buffered--;
			if (next === null) {
				slots.delete(peerId);
				direct.delete(peerId);
				return;
			}
			switch (next.phase) {
				case "buffered":
					buffered++;
					direct.delete(peerId);
					break;
				case "direct":
					direct.set(peerId, next.peer);
					break;
				case "banned":
					direct.delete(peerId);
					break;
				default: unreachable(next);
			}
			slots.set(peerId, next);
		}
	};
};
const createOverlayManager = ({ selfId: initialSelfId, appId = "", roomId: initialRoomId = "", password = "", config: rawConfig, descriptorTtlMs = defaultDescriptorTtlMs, unreachableGraceMs = defaultUnreachableGraceMs, requiredPeerIdleTtlMs, quarantineTtlMs, bootstrapSettleMs, maxUsers, getLocalEndpointIdentity, getLocalUserIdentity, onVirtualPeerJoin, onVirtualPeerLeave, onDeliverData, authorizePeerAction, onPeerDescriptorCert, onError }) => {
	const config = normalizeTopologyConfig(rawConfig);
	let selfId = initialSelfId ?? "";
	let roomId = initialRoomId;
	let lifecycle = "active";
	let localCryptoIdentityP = null;
	const neighbors = createNeighborSlots();
	const activeDirectPeers = neighbors.directPeers;
	const transitionNeighborSlot = neighbors.transition;
	const actionAuthorities = /* @__PURE__ */ new Map();
	const isDestroyed = () => lifecycle === "closed";
	const isPeerBanned = (id) => neighbors.get(id)?.phase === "banned";
	const stats = {
		messagesSent: 0,
		messagesReceived: 0,
		messagesForwarded: 0,
		duplicatesDropped: 0,
		signatureFailures: 0
	};
	let localUserId;
	if (getLocalUserIdentity) Promise.resolve(getLocalUserIdentity()).then((u) => {
		if (u?.userId && !isDestroyed()) {
			localUserId = u.userId;
			router?.bumpTopologyVersion();
		}
	}).catch(noOp);
	const sendToDirectNeighbor = (peerId, frame) => {
		const peer = activeDirectPeers.get(peerId);
		if (!isPeerUsable(peer)) return false;
		try {
			peer.sendData(frame);
			return true;
		} catch {
			return false;
		}
	};
	const hasUsableDirectPeer = () => {
		for (const peer of activeDirectPeers.values()) if (isPeerUsable(peer)) return true;
		return false;
	};
	const seq = createOverlaySequencer({
		getAppId: () => appId,
		getRoomId: () => roomId,
		getSelfId: () => selfId,
		isPinnedOrigin: (k) => activeDirectPeers.has(k) || descriptors.hasDescriptor(k)
	});
	if (selfId) seq.syncSeqFloor(selfId);
	const syncSelfIdFromIdentity = (peerId) => {
		if (!initialSelfId && peerId && peerId !== selfId) {
			const prevSelfId = selfId;
			selfId = peerId;
			descriptors?.syncSelfIdChange(prevSelfId, selfId);
			seq.syncSeqFloor(selfId);
			router?.recomputeTopologyAndRoutes();
			router?.syncTargets();
			return;
		}
		seq.syncSeqFloor(selfId);
	};
	if (getLocalEndpointIdentity) Promise.resolve(getLocalEndpointIdentity()).then((ep) => {
		if (ep?.peerId && !isDestroyed()) syncSelfIdFromIdentity(ep.peerId);
	}).catch(noOp);
	const maybePublishDescriptor = () => {
		if (lifecycle === "active" && activeDirectPeers.size > 0) descriptors.publishLocalDescriptor().catch(noOp);
	};
	const loadLocalCryptoIdentity = () => localCryptoIdentityP ??= (async () => {
		const [endpointId, encPair] = await all([getLocalEndpointIdentity ? Promise.resolve(getLocalEndpointIdentity()) : createEndpointIdentity(), crypto.subtle.generateKey({
			name: "ECDH",
			namedCurve: "P-256"
		}, false, ["deriveKey", "deriveBits"])]);
		const rawEncPubJwk = await crypto.subtle.exportKey("jwk", encPair.publicKey);
		syncSelfIdFromIdentity(endpointId.peerId);
		const identity = {
			peerId: endpointId.peerId,
			signPrivateKey: endpointId.signPrivateKey,
			signPubKey: jwkToCompactPub(endpointId.signPubJwk),
			encPrivateKey: encPair.privateKey,
			encPubKey: jwkToCompactPub(rawEncPubJwk)
		};
		maybePublishDescriptor();
		return identity;
	})().catch((err) => {
		localCryptoIdentityP = null;
		throw err;
	});
	const getDirectPeer = (id) => activeDirectPeers.get(id);
	const getLocalUserId = () => localUserId;
	const isVirtualPeer = (id) => router.virtualTransports.has(id);
	const sharedDeps = {
		appId,
		isDestroyed,
		getSelfId: () => selfId,
		getRoomId: () => roomId,
		isDirectPeer: (id) => activeDirectPeers.has(id),
		getDirectPeerIds: () => activeDirectPeers.keys(),
		getDirectPeerCount: () => activeDirectPeers.size,
		isPeerBanned
	};
	const evictVirtualPeer = (peerId, reason) => {
		dataPlane.purgePeerDataState(peerId);
		router.removeVirtualPeer(peerId, reason, true);
	};
	const descriptors = createDescriptorStore({
		...sharedDeps,
		password,
		descriptorTtlMs,
		maxUsers,
		seq,
		canPublish: () => lifecycle === "active",
		getLocalUserId,
		getLocalUserIdentity,
		loadLocalCryptoIdentity,
		syncSelfIdFromIdentity,
		isVirtualPeer,
		getDiscoveredCandidateCount: () => router.getDiscoveredCandidateCount(),
		computeEffectiveTargets: () => router.computeEffectiveTargets(),
		sendToDirectNeighbor,
		recordSignatureFailure: () => {
			stats.signatureFailures++;
		},
		onTopologyChanged: () => router.recomputeTopologyAndRoutes(),
		onEvictVirtualPeer: evictVirtualPeer,
		onOriginDescriptorVerified: (peerId, encKeyRotated) => {
			if (encKeyRotated) dataPlane.invalidatePairwiseKey(peerId);
			dataPlane.replayEarlyFramesForOrigin(peerId);
		},
		hasBufferedFramesForOrigin: (peerId) => dataPlane.hasBufferedFrames(peerId),
		onPeerDescriptorCert,
		onError
	});
	const dataPlane = createOverlayDataPlane({
		...sharedDeps,
		seq,
		descriptors,
		getRouter: () => router,
		stats,
		loadLocalCryptoIdentity,
		syncSelfIdFromIdentity,
		getDirectPeer,
		hasUsableDirectPeer,
		sendToDirectNeighbor,
		getActionRequiredRoles: (type) => actionAuthorities.get(type),
		authorizePeerAction,
		onDeliverData
	});
	const router = createOverlayRouter({
		...sharedDeps,
		password,
		maxDirectPeers: config.maxDirectPeers,
		unreachableGraceMs,
		requiredPeerIdleTtlMs,
		quarantineTtlMs,
		bootstrapSettleMs,
		descriptors,
		getLocalUserId,
		getDirectPeer,
		createVirtualTransport: dataPlane.createVirtualTransport,
		onVirtualTransportDetached: dataPlane.onVirtualTransportDetached,
		onVirtualPeerJoin,
		onVirtualPeerLeave,
		onVirtualPeerReady: dataPlane.flushBufferedForOrigin
	});
	loadLocalCryptoIdentity().catch((err) => {
		if (!isDestroyed()) onError?.(err);
	});
	const applyPeerBan = (peerId) => {
		const wasDirect = neighbors.get(peerId)?.phase === "direct";
		transitionNeighborSlot(peerId, { phase: "banned" });
		descriptors.markLeft(peerId, descriptors.getDescriptor(peerId)?.seq ?? Number.MAX_SAFE_INTEGER);
		if (wasDirect) {
			dataPlane.purgePeerDataState(peerId);
			router.onDirectPeerRemoved(peerId);
		} else {
			evictVirtualPeer(peerId, peerBannedErr);
			router.recomputeTopologyAndRoutes();
		}
		maybePublishDescriptor();
	};
	const isOverlayFrame = (data) => data.byteLength >= 2 && new Uint8Array(data, 0, 1)[0] === 4;
	const handleOverlayFrame = (fromPeerId, data) => {
		if (isDestroyed() || data.byteLength > 17408) return;
		if (isPeerBanned(fromPeerId)) {
			stats.signatureFailures++;
			return;
		}
		const bytes = new Uint8Array(data);
		if (bytes.byteLength < 2 || bytes[0] !== 4) return;
		const kind = bytes[1];
		if (kind === 1) {
			try {
				descriptors.dispatchControlMessage(fromPeerId, fromJson(decodeBytes(bytes.subarray(2))));
			} catch {}
			return;
		}
		if (kind === 2 || kind === 3) {
			const parsed = unpackOverlayFrame(bytes.slice());
			if (!parsed) return;
			seq.enqueuePeerTask(fromPeerId, () => dataPlane.handleOverlayBinary(fromPeerId, parsed));
		}
	};
	return {
		config,
		isOverlayFrame,
		handleOverlayFrame,
		handleFrame: (fromPeerId, data) => {
			if (!isOverlayFrame(data)) return false;
			if (isDestroyed() || data.byteLength > 17408) return true;
			const slot = neighbors.get(fromPeerId);
			if (!slot) {
				if (neighbors.bufferedCount() >= maxBufferedPreDirectPeers) {
					for (const [id, candidate] of neighbors.entries()) if (candidate.phase === "buffered") {
						transitionNeighborSlot(id, null);
						break;
					}
				}
				transitionNeighborSlot(fromPeerId, {
					phase: "buffered",
					frames: [data.slice(0)]
				});
				return true;
			}
			switch (slot.phase) {
				case "banned":
					stats.signatureFailures++;
					return true;
				case "direct":
					handleOverlayFrame(fromPeerId, data);
					return true;
				case "buffered":
					if (slot.frames.length < maxBufferedPreDirectFramesPerPeer) slot.frames.push(data.slice(0));
					return true;
				default: return unreachable(slot);
			}
		},
		addDirectPeer: (peerId, peer) => {
			if (isDestroyed()) return;
			router.clearQuarantined(peerId);
			const prevSlot = neighbors.get(peerId);
			if (!router.isAllowedTargetPeer(peerId)) {
				if (prevSlot?.phase === "buffered") transitionNeighborSlot(peerId, null);
				return;
			}
			const queuedFrames = prevSlot?.phase === "buffered" ? prevSlot.frames : void 0;
			descriptors.clearLeft(peerId);
			descriptors.addKnownPeer(peerId);
			transitionNeighborSlot(peerId, {
				phase: "direct",
				peer
			});
			router.onDirectPeerAdded(peerId);
			if (queuedFrames) for (const frame of queuedFrames) {
				if (neighbors.get(peerId)?.phase !== "direct") break;
				handleOverlayFrame(peerId, frame);
			}
			if (lifecycle === "active" && neighbors.get(peerId)?.phase === "direct") descriptors.sendInitialKnownDescriptors(peerId);
		},
		removeDirectPeer: (peerId, peer, reason) => {
			if (isDestroyed()) return;
			if (reason === peerBannedErr) {
				applyPeerBan(peerId);
				return;
			}
			const slot = neighbors.get(peerId);
			if (slot?.phase === "banned") return;
			if (slot?.phase === "direct" && peer && slot.peer !== peer) return;
			if (slot?.phase !== "direct") {
				if (slot?.phase === "buffered") transitionNeighborSlot(peerId, null);
				const violation = isProtocolViolation(reason);
				if (peer) {
					if (violation) {
						router.quarantinePeer(peerId);
						dataPlane.purgePeerDataState(peerId);
						router.removeVirtualPeer(peerId, reason);
						router.recomputeTopologyAndRoutes();
						return;
					}
					const existingVTransport = router.virtualTransports.get(peerId);
					if (existingVTransport && router.getRoute(peerId)) onVirtualPeerJoin(peerId, existingVTransport);
					else if (!existingVTransport) {
						if (!descriptors.hasDescriptor(peerId)) evictVirtualPeer(peerId, peerDisconnectedErr);
						router.recomputeTopologyAndRoutes();
					}
					return;
				}
				if (reason === peerLeftRoomErr) {
					descriptors.markLeft(peerId, descriptors.getDescriptor(peerId)?.seq ?? 0);
					evictVirtualPeer(peerId, reason);
					router.recomputeTopologyAndRoutes();
					return;
				}
				if (violation) {
					router.quarantinePeer(peerId);
					dataPlane.purgePeerDataState(peerId);
				}
				router.removeVirtualPeer(peerId, reason ?? peerDisconnectedErr);
				if (violation) router.recomputeTopologyAndRoutes();
				return;
			}
			transitionNeighborSlot(peerId, null);
			if (isProtocolViolation(reason)) router.quarantinePeer(peerId);
			descriptors.markLeft(peerId);
			dataPlane.purgePeerDataState(peerId);
			router.onDirectPeerRemoved(peerId);
			maybePublishDescriptor();
		},
		isDirectPeer: sharedDeps.isDirectPeer,
		isVirtualPeer,
		canBroadcastDirectMesh: () => activeDirectPeers.size === 0 || router.virtualTransports.size === 0 && descriptors.hasConvergedDirectMesh(),
		getRoute: router.getRoute,
		broadcastInline: dataPlane.broadcastInline,
		sendUnicast: dataPlane.sendUnicast,
		reserveInboundDirectPeer: (peerId) => router.requireDirectPeer(peerId, "reserve"),
		requireDirectPeer: (peerId, options) => router.requireDirectPeer(peerId, options?.dial === false ? "lease" : "dial"),
		setPeerMediaPinned: router.setPeerMediaPinned,
		acceptMediaConnectRequest: router.acceptMediaConnectRequest,
		notePeerDiscovered: router.notePeerDiscovered,
		shouldConnectPeer: router.shouldConnectPeer,
		getTargetNeighbors: router.getTargetNeighbors,
		syncTargets: router.syncTargets,
		setOnTargetsChanged: router.setOnTargetsChanged,
		announceLeave: async () => {
			if (lifecycle !== "active") return;
			lifecycle = "leaving";
			if (!activeDirectPeers.size) return;
			const leaveSeq = seq.nextDescSeq();
			try {
				const id = await loadLocalCryptoIdentity();
				syncSelfIdFromIdentity(id.peerId);
				if (isDestroyed() || !selfId) return;
				const sig = await signOverlayPayload(id.signPrivateKey, canonicalLeaveHeader(selfId, leaveSeq, appId, roomId), emptyBytes);
				if (isDestroyed() || !activeDirectPeers.size) return;
				const packet = packOverlayControl({
					t: "leave",
					peerId: selfId,
					seq: leaveSeq,
					sig
				});
				for (const neighborId of activeDirectPeers.keys()) sendToDirectNeighbor(neighborId, packet);
			} catch {}
		},
		destroy: () => {
			if (lifecycle === "closed") return;
			lifecycle = "closed";
			descriptors.destroy();
			router.destroy();
			dataPlane.destroy();
			seq.clear();
			neighbors.clear();
			actionAuthorities.clear();
		},
		getSnapshot: () => {
			const directPeerIds = [...activeDirectPeers.keys()].sort();
			return {
				peerId: selfId,
				directPeerIds,
				roomPeerIds: [.../* @__PURE__ */ new Set([...directPeerIds, ...router.virtualTransports.keys()])].sort(),
				routes: router.getRoutesCopy(),
				stats: { ...stats }
			};
		},
		getLocalCryptoIdentity: loadLocalCryptoIdentity,
		getPeerUserId: (peerId) => descriptors.getDescriptor(peerId)?.userId,
		getPeerSignPublicKey: descriptors.getSignPubKey,
		setPeerSignPublicKey: descriptors.setPeerSignPublicKey,
		setLocalRoleCertificate: descriptors.setLocalRoleCertificate,
		markPeerBanned: (peerId) => {
			if (isDestroyed()) return;
			applyPeerBan(peerId);
		},
		unmarkPeerBanned: (peerId) => {
			if (isDestroyed() || neighbors.get(peerId)?.phase !== "banned") return;
			transitionNeighborSlot(peerId, null);
			descriptors.clearLeft(peerId);
			router.recomputeTopologyAndRoutes();
		},
		isPeerBanned,
		registerActionAuthority: (actionType, roles) => {
			if (roles.length > 0) actionAuthorities.set(actionType, [...roles]);
			else actionAuthorities.delete(actionType);
		},
		setRoomId: (effectiveRoomId) => {
			if (isDestroyed() || !effectiveRoomId || effectiveRoomId === roomId) return;
			roomId = effectiveRoomId;
			for (const vPeerId of Array.from(router.virtualTransports.keys())) if (!activeDirectPeers.has(vPeerId)) evictVirtualPeer(vPeerId, peerDisconnectedErr);
			seq.originReplay.clear();
			seq.seenMsgIds.clear();
			seq.resetFloor();
			descriptors.resetForRoomIdChange(activeDirectPeers.keys());
			dataPlane.resetRoomCryptoState();
			router.resetForRoomIdChange();
			router.recomputeTopologyAndRoutes();
			maybePublishDescriptor();
		}
	};
};

export { createOverlayManager };