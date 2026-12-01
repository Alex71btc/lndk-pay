package com.bolt12pay.companion;

final class OnchainEvent {
    private OnchainEvent() {}

    static boolean valid(String id, String stage, String backend, String network, String txid, long amount) {
        if (id == null || !id.matches("[0-9a-f]{64}") || txid == null || !txid.matches("[0-9a-f]{64}")) return false;
        if (!("lnd".equals(backend) || "phoenixd".equals(backend))) return false;
        if (!("mainnet".equals(network) || "testnet".equals(network) || "testnet4".equals(network)
                || "signet".equals(network) || "regtest".equals(network))) return false;
        if (amount <= 0 || amount > 2100000000000000L) return false;
        return "received".equals(stage) || "confirmed".equals(stage) || "lightning_available".equals(stage)
                || "sent".equals(stage) || "sent_confirmed".equals(stage);
    }
}
