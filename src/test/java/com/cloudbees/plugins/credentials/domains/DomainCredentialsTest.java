package com.cloudbees.plugins.credentials.domains;

import com.cloudbees.plugins.credentials.Credentials;
import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.impl.DummyIdCredentials;
import hudson.util.CopyOnWriteMap;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DomainCredentialsTest {

    @Test
    void migrateListToMapNormalizesLegacyArrayLists() {
        Domain customDomain = new Domain("custom", "Custom domain", Collections.emptyList());
        Credentials cred = new DummyIdCredentials("id-1", CredentialsScope.GLOBAL, "user", "pass", "desc");

        Map<Domain, List<Credentials>> cowMapWithArrayList = new CopyOnWriteMap.Hash<>();
        cowMapWithArrayList.put(Domain.global(), new CopyOnWriteArrayList<>());
        cowMapWithArrayList.put(customDomain, new ArrayList<>(Collections.singletonList(cred)));

        Map<Domain, List<Credentials>> migrated = DomainCredentials.migrateListToMap(cowMapWithArrayList, null);

        assertInstanceOf(CopyOnWriteMap.Hash.class, migrated);
        assertInstanceOf(CopyOnWriteArrayList.class, migrated.get(Domain.global()));
        assertInstanceOf(CopyOnWriteArrayList.class, migrated.get(customDomain));
        assertEquals(Collections.singletonList(cred), migrated.get(customDomain));
    }

    @Test
    void migrateListToMapNormalizesPlainHashMap() {
        Domain customDomain = new Domain("custom", "Custom domain", Collections.emptyList());
        Credentials cred = new DummyIdCredentials("id-1", CredentialsScope.GLOBAL, "user", "pass", "desc");

        Map<Domain, List<Credentials>> plainMap = new HashMap<>();
        plainMap.put(customDomain, new ArrayList<>(Collections.singletonList(cred)));

        Map<Domain, List<Credentials>> migrated = DomainCredentials.migrateListToMap(plainMap, null);

        assertInstanceOf(CopyOnWriteMap.Hash.class, migrated);
        assertTrue(migrated.containsKey(Domain.global()));
        assertInstanceOf(CopyOnWriteArrayList.class, migrated.get(Domain.global()));
        assertInstanceOf(CopyOnWriteArrayList.class, migrated.get(customDomain));
        assertEquals(Collections.singletonList(cred), migrated.get(customDomain));
    }

    @Test
    void migrateListToMapReturnsSameInstanceWhenAlreadyCopyOnWrite() {
        Map<Domain, List<Credentials>> existing = new CopyOnWriteMap.Hash<>();
        existing.put(Domain.global(), new CopyOnWriteArrayList<>());

        Map<Domain, List<Credentials>> migrated = DomainCredentials.migrateListToMap(existing, null);

        assertSame(existing, migrated);
    }
}
