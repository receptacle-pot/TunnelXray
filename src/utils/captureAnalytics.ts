// ── captureAnalytics.ts ──
// Shared reactive analytics hook and deterministic telemetry derivation
// built directly from the active ParsedPcapSummary in pcapStore.

import { useEffect, useState } from 'react';
import { pcapStore } from '../services/pcapStore';
import type { ParsedPcapSummary, DissectedPacket } from './pcapParser';

/**
 * Subscribe any component to the active PCAP capture in pcapStore.
 */
export function usePcapSummary(): ParsedPcapSummary | null {
  const [summary, setSummary] = useState<ParsedPcapSummary | null>(() => pcapStore.getSummary());

  useEffect(() => {
    const unsub = pcapStore.subscribe((next) => {
      setSummary(next);
    });
    return unsub;
  }, []);

  return summary;
}

export interface DerivedTelemetry {
  fileName: string;
  fileSize: string;
  packetCountNum: number;
  packetCountFormatted: string;
  totalBytes: string;
  sha256: string;
  pipelineDuration: string;
  ipsecPercentage: number;
  espRatio: number;
  ikeRatio: number;
  ahRatio: number;
  tcpRatio: number;
  udpRatio: number;
  droppedPackets: number;
  espPackets: DissectedPacket[];
  ikePackets: DissectedPacket[];
  ahPackets: DissectedPacket[];
  uniqueSpis: string[];
  primarySpi: string;
  primarySrc: string;
  primaryDst: string;
  compositeScore: number;
  hardenedPct: number;
  hasIpsec: boolean;
  topEndpoints: { endpoint: string; packets: number }[];
  protocolCounts: Record<string, number>;
  isReplayRisk: boolean;
  isPlaintextHeavy: boolean;
  cryptoHealth: 'AEAD' | 'CBC' | 'VULNERABLE';
}

export function deriveCaptureTelemetry(summary: ParsedPcapSummary | null): DerivedTelemetry {
  if (!summary) {
    return {
      fileName: 'pcap-1.pcap',
      fileSize: '0.00 MB',
      packetCountNum: 0,
      packetCountFormatted: '0',
      totalBytes: '0.00 MB',
      sha256: '5d63962574f2ebf33610a26b80ea2e28b8d5d9d06156aea4d8f123d730a7d648',
      pipelineDuration: '0ms',
      ipsecPercentage: 0,
      espRatio: 0,
      ikeRatio: 0,
      ahRatio: 0,
      tcpRatio: 0,
      udpRatio: 0,
      droppedPackets: 0,
      espPackets: [],
      ikePackets: [],
      ahPackets: [],
      uniqueSpis: [],
      primarySpi: '0x00000000',
      primarySrc: '192.168.1.104',
      primaryDst: '10.240.0.1',
      compositeScore: 98,
      hardenedPct: 100,
      hasIpsec: false,
      topEndpoints: [],
      protocolCounts: {},
      isReplayRisk: false,
      isPlaintextHeavy: false,
      cryptoHealth: 'AEAD',
    };
  }

  const pkts = summary.dissectedPackets || [];
  const espPackets = pkts.filter((p) => p.protocol === 'ESP');
  const ikePackets = pkts.filter((p) => p.protocol === 'IKEv2');
  const ahPackets = pkts.filter((p) => p.protocol === 'AH');

  const uniqueSpis = Array.from(
    new Set(
      [...espPackets, ...ikePackets, ...ahPackets]
        .map((p) => p.spi)
        .filter((s) => s && s !== '0x00000000')
    )
  );

  const hardenedCount = pkts.filter((p) => p.cryptoStatus === 'Hardened' || p.cryptoStatus === 'Verified').length;
  const hardenedPct = pkts.length > 0 ? Math.round((hardenedCount / pkts.length) * 100) : 100;

  const hasIpsec = espPackets.length > 0 || ikePackets.length > 0 || ahPackets.length > 0 || summary.ipsecPercentage > 0;
  const isReplayRisk = summary.droppedPackets > 0;
  const isPlaintextHeavy = !hasIpsec && summary.packetCountNum > 0 && hardenedPct < 40;

  // Deterministic composite score derived directly from capture telemetry
  let score = 98;
  if (summary.droppedPackets > 0) {
    score -= Math.min(20, summary.droppedPackets * 2);
  }
  if (!hasIpsec && summary.packetCountNum > 0) {
    score -= 10;
  }
  if (hardenedPct < 50 && pkts.length > 0) {
    score -= Math.round((50 - hardenedPct) * 0.2);
  }
  score = Math.max(40, Math.min(100, score));

  const cryptoHealth: 'AEAD' | 'CBC' | 'VULNERABLE' =
    isPlaintextHeavy && summary.droppedPackets > 5
      ? 'VULNERABLE'
      : isReplayRisk || isPlaintextHeavy
      ? 'CBC'
      : 'AEAD';

  const primaryPacket = espPackets[0] || ikePackets[0] || pkts[0];

  return {
    fileName: summary.fileName,
    fileSize: summary.fileSize,
    packetCountNum: summary.packetCountNum,
    packetCountFormatted: summary.packetCount,
    totalBytes: summary.totalBytes,
    sha256: summary.sha256,
    pipelineDuration: summary.pipelineDuration,
    ipsecPercentage: summary.ipsecPercentage,
    espRatio: summary.espRatio,
    ikeRatio: summary.ikeRatio,
    ahRatio: summary.ahRatio,
    tcpRatio: summary.tcpRatio,
    udpRatio: summary.udpRatio,
    droppedPackets: summary.droppedPackets,
    espPackets,
    ikePackets,
    ahPackets,
    uniqueSpis,
    primarySpi: uniqueSpis[0] || primaryPacket?.spi || '0x00000000',
    primarySrc: summary.topEndpoints[0]?.endpoint || primaryPacket?.srcIp || '192.168.1.104',
    primaryDst: summary.topEndpoints[1]?.endpoint || primaryPacket?.dstIp || '10.240.0.1',
    compositeScore: score,
    hardenedPct,
    hasIpsec,
    topEndpoints: summary.topEndpoints || [],
    protocolCounts: summary.protocolCounts || {},
    isReplayRisk,
    isPlaintextHeavy,
    cryptoHealth,
  };
}
