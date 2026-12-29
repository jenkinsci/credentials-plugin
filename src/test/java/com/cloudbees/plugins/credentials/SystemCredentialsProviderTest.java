/*
 * The MIT License
 *
 * Copyright (c) 2011-2012, CloudBees, Inc., Stephen Connolly.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package com.cloudbees.plugins.credentials;

import com.cloudbees.plugins.credentials.common.IdCredentials;
import com.cloudbees.plugins.credentials.domains.Domain;
import com.cloudbees.plugins.credentials.impl.DummyCredentials;
import com.cloudbees.plugins.credentials.impl.DummyIdCredentials;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.BulkChange;
import hudson.Launcher;
import hudson.model.AbstractBuild;
import hudson.model.AbstractProject;
import hudson.model.BuildListener;
import hudson.model.Computer;
import hudson.model.FreeStyleProject;
import hudson.model.Item;
import hudson.model.Result;
import hudson.model.User;
import hudson.security.ACL;
import hudson.security.ACLContext;
import hudson.tasks.BuildStepDescriptor;
import hudson.tasks.Builder;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import jenkins.security.QueueItemAuthenticatorConfiguration;
import org.acegisecurity.Authentication;
import org.apache.commons.io.FileUtils;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.MockAuthorizationStrategy;
import org.jvnet.hudson.test.MockQueueItemAuthenticator;
import org.jvnet.hudson.test.TestExtension;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.kohsuke.stapler.DataBoundConstructor;

import static org.junit.jupiter.api.Assertions.*;

@WithJenkins
class SystemCredentialsProviderTest {

    @Test
    void saveAndLoad(JenkinsRule r) throws Exception {
        assertTrue(CredentialsProvider.lookupCredentials(Credentials.class).isEmpty());
        SystemCredentialsProvider.getInstance().save();
        assertTrue(new SystemCredentialsProvider().getCredentials().isEmpty());
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new DummyCredentials(CredentialsScope.SYSTEM, "foo", "bar"));
        assertFalse(CredentialsProvider.lookupCredentials(Credentials.class).isEmpty());
        assertTrue(new SystemCredentialsProvider().getCredentials().isEmpty());
        SystemCredentialsProvider.getInstance().save();
        assertFalse(new SystemCredentialsProvider().getCredentials().isEmpty());
    }

    @Test
    void malformedInput(JenkinsRule r) throws Exception {
        assertTrue(CredentialsProvider.lookupCredentials(Credentials.class).isEmpty());
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new DummyCredentials(CredentialsScope.SYSTEM, "foo", "bar"));
        assertFalse(CredentialsProvider.lookupCredentials(Credentials.class).isEmpty());
        assertTrue(new SystemCredentialsProvider().getCredentials().isEmpty());
        SystemCredentialsProvider.getInstance().save();
        assertFalse(new SystemCredentialsProvider().getCredentials().isEmpty());
        FileUtils.writeStringToFile(SystemCredentialsProvider.getConfigFile().getFile(), "<<barf>>", StandardCharsets.UTF_8);
        assertTrue(new SystemCredentialsProvider().getCredentials().isEmpty());
    }

    @Test
    void loadReadsTheFileAgain(JenkinsRule r) throws Exception {
        SystemCredentialsProvider p = SystemCredentialsProvider.getInstance();
        p.getCredentials().add(new DummyIdCredentials("first", CredentialsScope.GLOBAL, "user", "secret", "one"));
        p.save();
        File file = SystemCredentialsProvider.getConfigFile().getFile();
        // changed by something other than this provider: another Jenkins sharing the file, or an administrator
        String xml = FileUtils.readFileToString(file, StandardCharsets.UTF_8);
        FileUtils.writeStringToFile(file, xml.replace("<id>first</id>", "<id>second</id>"), StandardCharsets.UTF_8);
        p.load();
        assertEquals(1, p.getCredentials().size());
        IdCredentials c = (IdCredentials) p.getCredentials().get(0);
        assertEquals("second", c.getId());
        assertEquals("secret", ((DummyIdCredentials) c).getPassword().getPlainText(), "the secret still decrypts");
        assertSame(p, SystemCredentialsProvider.getInstance(), "loaded into the live provider");
        assertEquals(1, CredentialsProvider.lookupCredentialsInItemGroup(IdCredentials.class, r.jenkins, null).size());
    }

    @Test
    void loadKeepsTheCredentialsWithoutTheFile(JenkinsRule r) throws Exception {
        SystemCredentialsProvider p = SystemCredentialsProvider.getInstance();
        p.getCredentials().add(new DummyIdCredentials("kept", CredentialsScope.GLOBAL, "user", "secret", "one"));
        p.save();
        assertTrue(SystemCredentialsProvider.getConfigFile().getFile().delete());
        p.load();
        assertEquals(1, p.getCredentials().size());
    }

    @Test
    void smokes(JenkinsRule r) {
        assertFalse(CredentialsProvider.allCredentialsDescriptors().isEmpty());
        assertNotNull(SystemCredentialsProvider.getInstance().getDescriptor());
        assertNotNull(SystemCredentialsProvider.getInstance().getCredentials());
    }

    @Test
    void given_globalScopeCredential_when_builtAsSystem_then_credentialFound(JenkinsRule r) throws Exception {
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new DummyIdCredentials("foo-manchu", CredentialsScope.GLOBAL, "foo", "manchu", "Dr. Fu Manchu")
        );
        FreeStyleProject prj = r.createFreeStyleProject();
        prj.getBuildersList().add(new HasCredentialBuilder("foo-manchu"));
        r.buildAndAssertSuccess(prj);
    }

    @Test
    void given_systemScopeCredential_when_builtAsSystem_then_credentialNotFound(JenkinsRule r) throws Exception {
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new DummyIdCredentials("foo-manchu", CredentialsScope.SYSTEM, "foo", "manchu", "Dr. Fu Manchu")
        );
        FreeStyleProject prj = r.createFreeStyleProject();
        prj.getBuildersList().add(new HasCredentialBuilder("foo-manchu"));
        r.assertBuildStatus(Result.FAILURE, prj.scheduleBuild2(0).get());
    }

    @Test
    void given_globalScopeCredential_when_builtAsUserWithUseItem_then_credentialFound(JenkinsRule r) throws Exception {
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new DummyIdCredentials("foo-manchu", CredentialsScope.GLOBAL, "foo", "manchu", "Dr. Fu Manchu")
        );
        FreeStyleProject prj = r.createFreeStyleProject();
        prj.getBuildersList().add(new HasCredentialBuilder("foo-manchu"));

        JenkinsRule.DummySecurityRealm realm = r.createDummySecurityRealm();
        r.jenkins.setSecurityRealm(realm);

        MockAuthorizationStrategy strategy = new MockAuthorizationStrategy();
        strategy.grant(CredentialsProvider.USE_ITEM).everywhere().to("bob");
        strategy.grant(Item.BUILD).everywhere().to("bob");
        strategy.grant(Computer.BUILD).everywhere().to("bob");

        r.jenkins.setAuthorizationStrategy(strategy);
        HashMap<String, Authentication> jobsToUsers = new HashMap<>();
        jobsToUsers.put(prj.getFullName(), User.getById("bob", true).impersonate());
        MockQueueItemAuthenticator authenticator = new MockQueueItemAuthenticator(jobsToUsers);

        QueueItemAuthenticatorConfiguration.get().getAuthenticators().clear();
        QueueItemAuthenticatorConfiguration.get().getAuthenticators().add(authenticator);
        r.buildAndAssertSuccess(prj);
    }

    @Test
    void given_globalScopeCredential_when_builtAsUserWithoutUseItem_then_credentialNotFound(JenkinsRule r) throws Exception {
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new DummyIdCredentials("foo-manchu", CredentialsScope.GLOBAL, "foo", "manchu", "Dr. Fu Manchu")
        );
        FreeStyleProject prj = r.createFreeStyleProject();
        prj.getBuildersList().add(new HasCredentialBuilder("foo-manchu"));

        JenkinsRule.DummySecurityRealm realm = r.createDummySecurityRealm();
        r.jenkins.setSecurityRealm(realm);

        MockAuthorizationStrategy strategy = new MockAuthorizationStrategy();
        strategy.grant(Item.BUILD).everywhere().to("bob");
        strategy.grant(Computer.BUILD).everywhere().to("bob");

        r.jenkins.setAuthorizationStrategy(strategy);
        HashMap<String, Authentication> jobsToUsers = new HashMap<>();
        jobsToUsers.put(prj.getFullName(), User.getById("bob", true).impersonate());
        MockQueueItemAuthenticator authenticator = new MockQueueItemAuthenticator(jobsToUsers);

        QueueItemAuthenticatorConfiguration.get().getAuthenticators().clear();
        QueueItemAuthenticatorConfiguration.get().getAuthenticators().add(authenticator);
        r.assertBuildStatus(Result.FAILURE, prj.scheduleBuild2(0).get());
    }

    @Test
    void concurrentLookupAndMutationInCustomDomain(JenkinsRule r) throws Exception {
        CredentialsStore store = CredentialsProvider.lookupStores(r.jenkins).iterator().next();
        Domain customDomain = new Domain("custom", "Custom domain for concurrency test", Collections.emptyList());
        assertTrue(store.addDomain(customDomain, Collections.emptyList()));

        try (BulkChange bc = new BulkChange(SystemCredentialsProvider.getInstance())) {
            for (int i = 0; i < 50; i++) {
                store.addCredentials(customDomain,
                        new DummyIdCredentials("seed-" + i, CredentialsScope.GLOBAL, "user", "pass", "seed " + i));
            }
            bc.commit();
        }

        int readerCount = 4;
        ExecutorService executor = Executors.newFixedThreadPool(readerCount + 1);
        CountDownLatch ready = new CountDownLatch(readerCount + 1);
        CountDownLatch start = new CountDownLatch(1);
        AtomicBoolean writerDone = new AtomicBoolean(false);
        AtomicReference<Throwable> failure = new AtomicReference<>();

        try {
            List<Future<?>> futures = new ArrayList<>();
            for (int i = 0; i < readerCount; i++) {
                futures.add(executor.submit(() -> {
                    ready.countDown();
                    try {
                        start.await(10, TimeUnit.SECONDS);
                        while (!writerDone.get() && failure.get() == null) {
                            CredentialsProvider.lookupCredentialsInItemGroup(
                                    DummyIdCredentials.class, r.jenkins, ACL.SYSTEM2, Collections.emptyList());
                        }
                    } catch (Throwable t) {
                        failure.compareAndSet(null, t);
                    }
                }));
            }

            futures.add(executor.submit(() -> {
                ready.countDown();
                try (ACLContext ignored = ACL.as2(ACL.SYSTEM2);
                     BulkChange bc = new BulkChange(SystemCredentialsProvider.getInstance())) {
                    start.await(10, TimeUnit.SECONDS);
                    for (int i = 0; i < 500 && failure.get() == null; i++) {
                        DummyIdCredentials cred = new DummyIdCredentials(
                                "mut-" + i, CredentialsScope.GLOBAL, "user", "pass", "mut " + i);
                        store.addCredentials(customDomain, cred);
                        store.removeCredentials(customDomain, cred);
                    }
                    bc.commit();
                } catch (Throwable t) {
                    failure.compareAndSet(null, t);
                } finally {
                    writerDone.set(true);
                }
            }));

            assertTrue(ready.await(10, TimeUnit.SECONDS), "All worker threads should be ready");
            start.countDown();

            for (Future<?> future : futures) {
                future.get(30, TimeUnit.SECONDS);
            }
        } finally {
            executor.shutdownNow();
            assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS), "Executor should terminate cleanly");
        }

        if (failure.get() != null) {
            throw new AssertionError("Concurrent credential lookup/mutation failed", failure.get());
        }
    }

    @Test
    void loadNormalizesLegacyArrayListDomains(JenkinsRule r) throws Exception {
        SystemCredentialsProvider p = SystemCredentialsProvider.getInstance();
        CredentialsStore store = CredentialsProvider.lookupStores(r.jenkins).iterator().next();
        Domain customDomain = new Domain("legacy", "Legacy domain", Collections.emptyList());
        DummyIdCredentials cred = new DummyIdCredentials("legacy-cred", CredentialsScope.GLOBAL, "user", "secret", "desc");
        assertTrue(store.addDomain(customDomain, Collections.singletonList(cred)));

        // Simulate a legacy credentials.xml where addDomain() previously serialized the domain list as <list> (ArrayList)
        File file = SystemCredentialsProvider.getConfigFile().getFile();
        String xml = FileUtils.readFileToString(file, StandardCharsets.UTF_8);
        String legacyXml = xml.replace("<java.util.concurrent.CopyOnWriteArrayList>", "<list>")
                .replace("</java.util.concurrent.CopyOnWriteArrayList>", "</list>");
        FileUtils.writeStringToFile(file, legacyXml, StandardCharsets.UTF_8);

        p.load();

        List<Credentials> loadedList = p.getDomainCredentialsMap().get(customDomain);
        assertNotNull(loadedList);
        assertInstanceOf(CopyOnWriteArrayList.class, loadedList);
        assertEquals(1, loadedList.size());
        assertEquals("legacy-cred", ((IdCredentials) loadedList.get(0)).getId());

        // Verify XStream round-trip save & reload preserves the credential and secret
        p.save();
        p.load();
        List<DummyIdCredentials> found = CredentialsProvider.lookupCredentialsInItemGroup(
                DummyIdCredentials.class, r.jenkins, ACL.SYSTEM2, Collections.emptyList());
        assertEquals(1, found.size());
        assertEquals("legacy-cred", found.get(0).getId());
        assertEquals("secret", found.get(0).getPassword().getPlainText());
    }

    public static class HasCredentialBuilder extends Builder {

        private final String id;

        @DataBoundConstructor
        public HasCredentialBuilder(String id) {
            this.id = id;
        }

        public String getId() {
            return id;
        }

        @Override
        public boolean perform(AbstractBuild<?, ?> build, Launcher launcher, BuildListener listener) {
            IdCredentials credentials = CredentialsProvider.findCredentialById(id, IdCredentials.class, build);
            if (credentials == null) {
                listener.getLogger().printf("Could not find any credentials with id %s%n", id);
                build.setResult(Result.FAILURE);
                return false;
            } else {
                listener.getLogger().printf("Found %s credentials with id %s%n", CredentialsNameProvider.name(credentials), id);
                return true;
            }
        }

        @TestExtension
        public static class DescriptorImpl extends BuildStepDescriptor<Builder> {

            @Override
            public boolean isApplicable(Class<? extends AbstractProject> jobType) {
                return true;
            }

            @NonNull
            @Override
            public String getDisplayName() {
                return "Probe credentials exist";
            }
        }
    }

}
