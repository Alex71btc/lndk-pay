package com.bolt12pay.companion;

import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertFalse;
import org.junit.Test;

public final class OnchainEventTest {
    @Test public void acceptsDocumentedStagesAndNetworksOnly() {
        for (String stage : new String[]{"received","confirmed","lightning_available","sent","sent_confirmed"}) {
            assertTrue(OnchainEvent.valid("ab".repeat(32),stage,"phoenixd","mainnet","cd".repeat(32),1000));
        }
        assertFalse(OnchainEvent.valid("ab".repeat(32),"settled","phoenixd","mainnet","cd".repeat(32),1000));
        assertFalse(OnchainEvent.valid("ab".repeat(32),"received","other","mainnet","cd".repeat(32),1000));
        assertFalse(OnchainEvent.valid("ab".repeat(32),"received","lnd","other","cd".repeat(32),1000));
    }
    @Test public void rejectsMalformedIdentifiersAndAmounts() {
        assertFalse(OnchainEvent.valid("invalid","sent","lnd","signet","cd".repeat(32),1000));
        assertFalse(OnchainEvent.valid("ab".repeat(32),"sent","lnd","signet","https://example.com",1000));
        assertFalse(OnchainEvent.valid("ab".repeat(32),"sent","lnd","signet","cd".repeat(32),0));
        assertFalse(OnchainEvent.valid("ab".repeat(32),"sent","lnd","signet","cd".repeat(32),2100000000000001L));
    }
}
