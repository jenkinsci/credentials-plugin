/*
 * The MIT License
 *
 * Copyright (c) 2026, Jenkins project contributors.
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

import com.cloudbees.hudson.plugins.folder.Folder;
import com.cloudbees.plugins.credentials.CredentialsApprovalConfiguration.ApprovedItem;
import com.cloudbees.plugins.credentials.CredentialsApprovalConfiguration.CredentialRestriction;
import com.cloudbees.plugins.credentials.CredentialsApprovalConfiguration.PendingApproval;
import com.cloudbees.plugins.credentials.common.StandardUsernamePasswordCredentials;
import com.cloudbees.plugins.credentials.domains.Domain;
import com.cloudbees.plugins.credentials.domains.DomainRequirement;
import com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl;
import edu.umd.cs.findbugs.annotations.NonNull;
import edu.umd.cs.findbugs.annotations.Nullable;
import hudson.ExtensionList;
import hudson.model.FreeStyleProject;
import hudson.model.ItemGroup;
import hudson.model.User;
import hudson.security.ACL;
import hudson.security.ACLContext;
import hudson.util.ListBoxModel;
import java.net.HttpURLConnection;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import jenkins.model.Jenkins;
import org.htmlunit.FailingHttpStatusCodeException;
import org.htmlunit.HttpMethod;
import org.htmlunit.WebRequest;
import org.htmlunit.html.HtmlForm;
import org.htmlunit.html.HtmlPage;
import org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition;
import org.jenkinsci.plugins.workflow.job.WorkflowJob;
import org.jenkinsci.plugins.workflow.job.WorkflowRun;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.MockAuthorizationStrategy;
import org.jvnet.hudson.test.MockFolder;
import org.jvnet.hudson.test.TestExtension;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.springframework.security.core.Authentication;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@WithJenkins
class CredentialsApprovalScopeTest {

    @Test
    void restrictedGlobalCredentialEnforcesApprovalAndPreservesDowngradeSafeXml(JenkinsRule r) throws Exception {
        FreeStyleProject jobA = r.createFreeStyleProject("job-a");
        FreeStyleProject jobB = r.createFreeStyleProject("job-b");

        UsernamePasswordCredentialsImpl cred = new UsernamePasswordCredentialsImpl(
                CredentialsScope.GLOBAL, "prod-deploy", "Prod Deploy", "deploy", "s3cr3t");
        SystemCredentialsProvider.getInstance().getCredentials().add(cred);
        SystemCredentialsProvider.getInstance().save();

        // Verify credentials.xml keeps standard GLOBAL scope (downgrade-safe)
        String credentialsXml = Files.readString(SystemCredentialsProvider.getConfigFile().getFile().toPath());
        assertThat(credentialsXml, containsString("<scope>GLOBAL</scope>"));

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);

        // Unrestricted: both jobs can use it (fast path)
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "prod-deploy", StandardUsernamePasswordCredentials.class, jobA, ACL.SYSTEM2, List.of()));

        // Mark restricted with no approved items
        config.restrict("prod-deploy");

        // Unapproved job: lookup, list, find, and null/root contexts are all blocked
        assertThat(CredentialsProvider.lookupCredentialsInItem(
                StandardUsernamePasswordCredentials.class, jobA, ACL.SYSTEM2, List.of()), empty());
        assertThat(CredentialsProvider.listCredentialsInItem(
                StandardUsernamePasswordCredentials.class, jobA, ACL.SYSTEM2, List.of(), CredentialsMatchers.always()),
                empty());
        assertThat("listCredentialsInItem must not spam pending approvals", config.getPendingApprovals(), empty());
        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "prod-deploy", StandardUsernamePasswordCredentials.class, null, ACL.SYSTEM2, List.of()));
        assertNull(CredentialsProvider.findCredentialByIdInItemGroup(
                "prod-deploy", StandardUsernamePasswordCredentials.class, r.jenkins, ACL.SYSTEM2, List.of()));

        // Approve jobA
        assertTrue(config.approve("prod-deploy", jobA.getFullName()));
        assertFalse(config.approve("prod-deploy", jobA.getFullName()));

        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "prod-deploy", StandardUsernamePasswordCredentials.class, jobA, ACL.SYSTEM2, List.of()));
        assertThat(CredentialsProvider.lookupCredentialsInItem(
                StandardUsernamePasswordCredentials.class, jobA, ACL.SYSTEM2, List.of()), hasSize(1));
        assertThat(CredentialsProvider.listCredentialsInItem(
                StandardUsernamePasswordCredentials.class, jobA, ACL.SYSTEM2, List.of(), CredentialsMatchers.always()),
                hasSize(1));

        // jobB remains blocked
        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "prod-deploy", StandardUsernamePasswordCredentials.class, jobB, ACL.SYSTEM2, List.of()));

        // Revoking approval keeps credential restricted and blocks jobA
        assertTrue(config.revoke("prod-deploy", jobA.getFullName()));
        assertTrue(config.isRestricted(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "prod-deploy"));
        assertThat(CredentialsProvider.lookupCredentialsInItem(
                StandardUsernamePasswordCredentials.class, jobA, ACL.SYSTEM2, List.of()), empty());
    }

    @Test
    void folderInheritanceAndExactSlashBoundary(JenkinsRule r) throws Exception {
        Folder alpha = r.jenkins.createProject(Folder.class, "alpha");
        FreeStyleProject alphaJob1 = alpha.createProject(FreeStyleProject.class, "job1");
        Folder alphaSub = alpha.createProject(Folder.class, "sub");
        FreeStyleProject alphaSubJob2 = alphaSub.createProject(FreeStyleProject.class, "job2");
        Folder alphaOther = r.jenkins.createProject(Folder.class, "alpha-other");
        FreeStyleProject alphaOtherJob1 = alphaOther.createProject(FreeStyleProject.class, "job1");

        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "folder-secret", "Folder Secret", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.approve("folder-secret", alpha.getFullName());

        assertThat(CredentialsProvider.findCredentialByIdInItemGroup(
                "folder-secret", StandardUsernamePasswordCredentials.class, alpha, ACL.SYSTEM2, List.of()),
                notNullValue());
        assertThat(CredentialsProvider.findCredentialByIdInItem(
                "folder-secret", StandardUsernamePasswordCredentials.class, alphaJob1, ACL.SYSTEM2, List.of()),
                notNullValue());
        assertThat(CredentialsProvider.findCredentialByIdInItem(
                "folder-secret", StandardUsernamePasswordCredentials.class, alphaSubJob2, ACL.SYSTEM2, List.of()),
                notNullValue());

        // Sibling prefix folders and jobs must NOT match
        assertThat(CredentialsProvider.findCredentialByIdInItemGroup(
                "folder-secret", StandardUsernamePasswordCredentials.class, alphaOther, ACL.SYSTEM2, List.of()),
                nullValue());
        assertThat(CredentialsProvider.findCredentialByIdInItem(
                "folder-secret", StandardUsernamePasswordCredentials.class, alphaOtherJob1, ACL.SYSTEM2, List.of()),
                nullValue());
    }

    @Test
    void folderStoreCredentialsUnaffectedBySystemStoreRestriction(JenkinsRule r) throws Exception {
        MockFolder folder = r.createFolder("team-folder");
        FreeStyleProject folderJob = folder.createProject(FreeStyleProject.class, "build");
        FreeStyleProject outsideJob = r.createFreeStyleProject("outside");

        // Add same ID "shared-id" in both System store (restricted) and Folder store (unrestricted)
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "shared-id", "System Cred", "sys-user", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsStore folderStore = CredentialsProvider.lookupStores(folder).iterator().next();
        folderStore.addCredentials(Domain.global(),
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "shared-id", "Folder Cred", "folder-user", "p"));

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.restrict("shared-id"); // restricts SystemCredentialsProvider$ProviderImpl only

        // Job in the folder resolves its own folder-store credential without admin approval
        StandardUsernamePasswordCredentials resolvedForFolderJob = CredentialsProvider.findCredentialByIdInItem(
                "shared-id", StandardUsernamePasswordCredentials.class, folderJob, ACL.SYSTEM2, List.of());
        assertNotNull(resolvedForFolderJob);
        assertEquals("folder-user", resolvedForFolderJob.getUsername());

        // Outside job cannot access the restricted system credential
        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "shared-id", StandardUsernamePasswordCredentials.class, outsideJob, ACL.SYSTEM2, List.of()));
    }

    @Test
    void credentialDeletionCleansUpRestrictionAndPreventsInheritanceOnRecreation(JenkinsRule r) throws Exception {
        FreeStyleProject job = r.createFreeStyleProject("consumer-job");
        CredentialsStore systemStore = CredentialsProvider.lookupStores(r.jenkins).iterator().next();

        UsernamePasswordCredentialsImpl original = new UsernamePasswordCredentialsImpl(
                CredentialsScope.GLOBAL, "ephemeral-cred", "Original", "u1", "p1");
        systemStore.addCredentials(Domain.global(), original);

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.approve("ephemeral-cred", job.getFullName());
        assertTrue(config.isRestricted(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "ephemeral-cred"));

        // Deleting credential cleans up its restriction immediately
        assertTrue(systemStore.removeCredentials(Domain.global(), original));
        assertFalse(config.isRestricted(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "ephemeral-cred"));
        assertThat(config.getRestrictions(), empty());

        // Recreating a credential with the same ID and restricting it does NOT inherit old job approval
        UsernamePasswordCredentialsImpl recreated = new UsernamePasswordCredentialsImpl(
                CredentialsScope.GLOBAL, "ephemeral-cred", "Recreated", "u2", "p2");
        systemStore.addCredentials(Domain.global(), recreated);
        config.restrict("ephemeral-cred");

        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "ephemeral-cred", StandardUsernamePasswordCredentials.class, job, ACL.SYSTEM2, List.of()));
    }

    @Test
    void firstUsePendingApprovalFlowAndWebSecurity(JenkinsRule r) throws Exception {
        r.jenkins.setSecurityRealm(r.createDummySecurityRealm());
        r.jenkins.setAuthorizationStrategy(new MockAuthorizationStrategy()
                .grant(Jenkins.ADMINISTER).everywhere().to("admin")
                .grant(Jenkins.READ, Jenkins.SYSTEM_READ).everywhere().to("viewer"));

        WorkflowJob pipeline = r.jenkins.createProject(WorkflowJob.class, "deploy-pipeline");
        pipeline.setDefinition(new CpsFlowDefinition("echo 'running'", true));
        WorkflowRun run = r.buildAndAssertSuccess(pipeline);

        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "pipe-secret", "Pipeline Secret", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.restrict("pipe-secret");

        // Exact lookup path used by withCredentials: findCredentialById(id, type, run)
        assertNull(CredentialsProvider.findCredentialById(
                "pipe-secret", StandardUsernamePasswordCredentials.class, run));
        // Duplicate denied lookup deduplicates cleanly
        assertNull(CredentialsProvider.findCredentialById(
                "pipe-secret", StandardUsernamePasswordCredentials.class, run));

        assertThat(config.getPendingApprovals(), hasSize(1));
        PendingApproval pending = config.getPendingApprovals().get(0);
        assertEquals("pipe-secret", pending.getCredentialId());
        assertEquals("deploy-pipeline", pending.getItemFullName());
        assertEquals(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, pending.getProvider());

        String approvePendingUrl = "descriptorByName/" + CredentialsApprovalConfiguration.class.getName()
                + "/approvePending?provider=" + CredentialsApprovalConfiguration.DEFAULT_PROVIDER
                + "&credentialId=pipe-secret&itemFullName=deploy-pipeline";

        // GET rejected with 405
        JenkinsRule.WebClient adminWc = r.createWebClient();
        adminWc.withBasicCredentials("admin");
        FailingHttpStatusCodeException getEx = assertThrows(FailingHttpStatusCodeException.class,
                () -> adminWc.goTo(approvePendingUrl));
        assertEquals(HttpURLConnection.HTTP_BAD_METHOD, getEx.getStatusCode());

        // Non-admin POST rejected with 403
        JenkinsRule.WebClient viewerWc = r.createWebClient();
        viewerWc.withBasicCredentials("viewer");
        WebRequest viewerReq = viewerWc.addCrumb(
                new WebRequest(r.getURL().toURI().resolve(approvePendingUrl).toURL(), HttpMethod.POST));
        FailingHttpStatusCodeException viewerEx = assertThrows(FailingHttpStatusCodeException.class,
                () -> viewerWc.getPage(viewerReq));
        assertEquals(HttpURLConnection.HTTP_FORBIDDEN, viewerEx.getStatusCode());
        assertThat(config.getPendingApprovals(), hasSize(1));

        // Admin POST approves pending request and removes it from pending list
        WebRequest adminReq = adminWc.addCrumb(
                new WebRequest(r.getURL().toURI().resolve(approvePendingUrl).toURL(), HttpMethod.POST));
        assertEquals(HttpURLConnection.HTTP_OK, adminWc.getPage(adminReq).getWebResponse().getStatusCode());
        assertThat(config.getPendingApprovals(), empty());

        // Subsequent Pipeline lookup succeeds
        StandardUsernamePasswordCredentials resolved = CredentialsProvider.findCredentialById(
                "pipe-secret", StandardUsernamePasswordCredentials.class, run);
        assertNotNull(resolved);
        assertEquals("pipe-secret", resolved.getId());
    }

    @Test
    void configPageRoundTripPreservesSpecialCharactersAndUnchangedSaves(JenkinsRule r) throws Exception {
        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);

        String specialItem = "team,one/job=alpha#1";
        config.setRestrictions(List.of(new CredentialRestriction(
                CredentialsApprovalConfiguration.DEFAULT_PROVIDER,
                "special-cred",
                List.of(new ApprovedItem("plain-job"), new ApprovedItem(specialItem)))));

        // Load /configureCredentials and submit unchanged via HTMLUnit
        JenkinsRule.WebClient wc = r.createWebClient();
        HtmlPage page = wc.goTo("configureCredentials");
        HtmlForm form = page.getFormByName("config");
        r.submit(form);

        assertThat(config.getRestrictions(), hasSize(1));
        CredentialRestriction saved = config.getRestrictions().get(0);
        assertEquals("special-cred", saved.getCredentialId());
        assertEquals(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, saved.getProvider());
        assertThat(saved.getApprovedItems().stream().map(ApprovedItem::getFullName).toList(),
                contains("plain-job", specialItem));
        assertTrue(config.isApproved(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "special-cred", specialItem));
    }

    @Test
    void staleConfigFormAndJobSaveDoNotClobberRuntimeApprovals(JenkinsRule r) throws Exception {
        FreeStyleProject preApprovedJob = r.createFreeStyleProject("pre-job");
        FreeStyleProject runtimeJob = r.createFreeStyleProject("runtime-job");

        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "stale-cred", "Stale", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.setRestrictions(List.of(new CredentialRestriction(
                CredentialsApprovalConfiguration.DEFAULT_PROVIDER,
                "stale-cred",
                List.of(new ApprovedItem(preApprovedJob.getFullName())))));

        // Open System Config page BEFORE runtime approval is granted (stale tab)
        JenkinsRule.WebClient wc = r.createWebClient();
        HtmlPage stalePage = wc.goTo("configureCredentials");
        HtmlForm staleForm = stalePage.getFormByName("config");

        // Concurrently grant a runtime approval for runtimeJob
        assertTrue(config.approve("stale-cred", runtimeJob.getFullName()));
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "stale-cred", StandardUsernamePasswordCredentials.class, runtimeJob, ACL.SYSTEM2, List.of()));

        // Submit the stale System Config form -> runtime approval MUST survive intact
        r.submit(staleForm);
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "stale-cred", StandardUsernamePasswordCredentials.class, runtimeJob, ACL.SYSTEM2, List.of()),
                "Stale System Config form submit must not clobber runtime approvals");
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "stale-cred", StandardUsernamePasswordCredentials.class, preApprovedJob, ACL.SYSTEM2, List.of()));

        // Save the job's config.xml -> runtime approval MUST survive intact
        runtimeJob.setDescription("updated job config");
        runtimeJob.save();
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "stale-cred", StandardUsernamePasswordCredentials.class, runtimeJob, ACL.SYSTEM2, List.of()),
                "Saving job config.xml must not affect runtime approvals");
    }

    @Test
    void crossFolderMoveInvalidatesRuntimeApprovalWhileSameFolderRenamePreservesIt(JenkinsRule r) throws Exception {
        Folder teamA = r.jenkins.createProject(Folder.class, "team-a");
        Folder untrusted = r.jenkins.createProject(Folder.class, "untrusted");
        FreeStyleProject job = teamA.createProject(FreeStyleProject.class, "deploy");

        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "move-cred", "Move", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.approve("move-cred", job.getFullName());

        // Same-folder rename preserves runtime approval
        job.renameTo("deploy-v2");
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "move-cred", StandardUsernamePasswordCredentials.class, job, ACL.SYSTEM2, List.of()));

        // Cross-folder move invalidates runtime approval (cannot carry approval into untrusted folder)
        hudson.model.Items.move(job, untrusted);
        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "move-cred", StandardUsernamePasswordCredentials.class, job, ACL.SYSTEM2, List.of()),
                "Moving an item across folders must invalidate its runtime approval");
        assertFalse(config.isApproved(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "move-cred", "untrusted/deploy-v2"));
    }

    @Test
    void sharedFolderCredentialsProviderDoesNotLeakToUnapprovedChildren(JenkinsRule r) throws Exception {
        MockFolder org = r.createFolder("org");
        MockFolder teamA = org.createProject(MockFolder.class, "team-a");
        MockFolder teamB = org.createProject(MockFolder.class, "team-b");
        FreeStyleProject jobA = teamA.createProject(FreeStyleProject.class, "job-a");
        FreeStyleProject jobB = teamB.createProject(FreeStyleProject.class, "job-b");

        // Define credential in parent folder "org" using MockFolderCredentialsProvider
        CredentialsStore orgStore = CredentialsProvider.lookupStores(org).iterator().next();
        orgStore.addCredentials(Domain.global(),
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "org-secret", "Org Secret", "u", "p"));

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.approve(MockFolderCredentialsProvider.class.getName(), "org-secret", teamA.getFullName());

        // Approved child folder job can access org-secret
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "org-secret", StandardUsernamePasswordCredentials.class, jobA, ACL.SYSTEM2, List.of()));

        // Unapproved sibling folder and its job are blocked across find, lookup, and direct lookupStores
        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "org-secret", StandardUsernamePasswordCredentials.class, jobB, ACL.SYSTEM2, List.of()));
        assertNull(CredentialsProvider.findCredentialByIdInItemGroup(
                "org-secret", StandardUsernamePasswordCredentials.class, teamB, ACL.SYSTEM2, List.of()));
        assertThat(CredentialsProvider.lookupCredentialsInItem(
                StandardUsernamePasswordCredentials.class, jobB, ACL.SYSTEM2, List.of()), empty());

        List<String> directStoreIdsForJobB = new ArrayList<>();
        for (CredentialsStore store : CredentialsProvider.lookupStores(jobB)) {
            for (Credentials c : store.getCredentials(Domain.global())) {
                if (c instanceof StandardUsernamePasswordCredentials sc) {
                    directStoreIdsForJobB.add(sc.getId());
                }
            }
        }
        assertThat(directStoreIdsForJobB, empty());
    }

    @Test
    void multibranchHierarchyScopingAllowsOnlyApprovedBranch(JenkinsRule r) throws Exception {
        Folder org = r.jenkins.createProject(Folder.class, "org");
        Folder multibranch = org.createProject(Folder.class, "my-service");
        WorkflowJob mainBranch = multibranch.createProject(WorkflowJob.class, "main");
        WorkflowJob prBranch = multibranch.createProject(WorkflowJob.class, "PR-42");

        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "mb-prod-key", "Prod Key", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        // Approve ONLY the main branch, not the parent multibranch project
        config.approve("mb-prod-key", mainBranch.getFullName());

        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "mb-prod-key", StandardUsernamePasswordCredentials.class, mainBranch, ACL.SYSTEM2, List.of()));
        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "mb-prod-key", StandardUsernamePasswordCredentials.class, prBranch, ACL.SYSTEM2, List.of()),
                "Unapproved PR branch must not inherit main branch approval");
        assertNull(CredentialsProvider.findCredentialByIdInItemGroup(
                "mb-prod-key", StandardUsernamePasswordCredentials.class, multibranch, ACL.SYSTEM2, List.of()),
                "Parent multibranch project must not be over-granted by single branch approval");
    }

    @Test
    void revokeRuntimeApprovalEndpointEnforcesAdminAndRequirePost(JenkinsRule r) throws Exception {
        r.jenkins.setSecurityRealm(r.createDummySecurityRealm());
        r.jenkins.setAuthorizationStrategy(new MockAuthorizationStrategy()
                .grant(Jenkins.ADMINISTER).everywhere().to("admin")
                .grant(Jenkins.READ, Jenkins.SYSTEM_READ).everywhere().to("viewer"));

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.approve("rev-cred", "rev-job");
        assertThat(config.getRuntimeApprovals(), hasSize(1));

        String revokeUrl = "descriptorByName/" + CredentialsApprovalConfiguration.class.getName()
                + "/revokeRuntimeApproval?provider=" + CredentialsApprovalConfiguration.DEFAULT_PROVIDER
                + "&credentialId=rev-cred&itemFullName=rev-job";

        JenkinsRule.WebClient adminWc = r.createWebClient();
        adminWc.withBasicCredentials("admin");
        FailingHttpStatusCodeException getEx = assertThrows(FailingHttpStatusCodeException.class,
                () -> adminWc.goTo(revokeUrl));
        assertEquals(HttpURLConnection.HTTP_BAD_METHOD, getEx.getStatusCode());

        JenkinsRule.WebClient viewerWc = r.createWebClient();
        viewerWc.withBasicCredentials("viewer");
        WebRequest viewerReq = viewerWc.addCrumb(
                new WebRequest(r.getURL().toURI().resolve(revokeUrl).toURL(), HttpMethod.POST));
        FailingHttpStatusCodeException viewerEx = assertThrows(FailingHttpStatusCodeException.class,
                () -> viewerWc.getPage(viewerReq));
        assertEquals(HttpURLConnection.HTTP_FORBIDDEN, viewerEx.getStatusCode());
        assertThat(config.getRuntimeApprovals(), hasSize(1));

        WebRequest adminReq = adminWc.addCrumb(
                new WebRequest(r.getURL().toURI().resolve(revokeUrl).toURL(), HttpMethod.POST));
        assertEquals(HttpURLConnection.HTTP_OK, adminWc.getPage(adminReq).getWebResponse().getStatusCode());
        assertThat(config.getRuntimeApprovals(), empty());
    }

    @Test
    void viewCredentialsActionAndDirectLookupStoresFilterRestrictedCredentials(JenkinsRule r) throws Exception {
        FreeStyleProject job = r.createFreeStyleProject("view-job");
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "restricted-view", "Restricted", "u", "p"));
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "open-view", "Open", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.restrict("restricted-view");

        // Admin ViewCredentialsAction on Jenkins root still sees both credentials
        ViewCredentialsAction rootAction = new ViewCredentialsAction(r.jenkins);
        assertThat(rootAction.getTableEntries().stream().map(ViewCredentialsAction.TableEntry::getId).toList(),
                containsInAnyOrder("restricted-view", "open-view"));

        // Unapproved job ViewCredentialsAction and direct lookupStores(job) hide restricted-view
        ViewCredentialsAction jobAction = new ViewCredentialsAction(job);
        assertThat(jobAction.getTableEntries().stream().map(ViewCredentialsAction.TableEntry::getId).toList(),
                contains("open-view"));

        List<String> directStoreIds = new ArrayList<>();
        for (CredentialsStore store : CredentialsProvider.lookupStores(job)) {
            for (Credentials c : store.getCredentials(Domain.global())) {
                if (c instanceof StandardUsernamePasswordCredentials sc) {
                    directStoreIds.add(sc.getId());
                }
            }
        }
        assertThat(directStoreIds, contains("open-view"));
        assertThat(directStoreIds, not(contains("restricted-view")));

        // After approval, job sees both
        config.approve("restricted-view", job.getFullName());
        assertThat(jobAction.getTableEntries().stream().map(ViewCredentialsAction.TableEntry::getId).toList(),
                containsInAnyOrder("restricted-view", "open-view"));
    }

    @Test
    void itemLifecycleRenameAndDeleteUpdateRestrictionsAndPendingApprovals(JenkinsRule r) throws Exception {
        Folder teamA = r.jenkins.createProject(Folder.class, "team-a");
        FreeStyleProject job1 = teamA.createProject(FreeStyleProject.class, "job1");
        Folder teamAB = r.jenkins.createProject(Folder.class, "team-ab");
        FreeStyleProject jobAB = teamAB.createProject(FreeStyleProject.class, "job1");

        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "lifecycle-cred", "Lifecycle", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.approve("lifecycle-cred", job1.getFullName());
        config.approve("lifecycle-cred", jobAB.getFullName());

        job1.renameTo("job1-renamed");
        assertTrue(config.isApproved(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "lifecycle-cred", "team-a/job1-renamed"));
        assertFalse(config.isApproved(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "lifecycle-cred", "team-a/job1"));

        teamA.renameTo("team-x");
        assertTrue(config.isApproved(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "lifecycle-cred", "team-x/job1-renamed"));
        assertTrue(config.isApproved(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "lifecycle-cred", "team-ab/job1"));

        job1.delete();
        assertFalse(config.isApproved(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "lifecycle-cred", "team-x/job1-renamed"));
        FreeStyleProject recreated = teamA.createProject(FreeStyleProject.class, "job1-renamed");
        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "lifecycle-cred", StandardUsernamePasswordCredentials.class, recreated, ACL.SYSTEM2, List.of()));
    }

    @Test
    void externalCredentialsProviderFilteredByProviderKey(JenkinsRule r) throws Exception {
        FreeStyleProject job = r.createFreeStyleProject("ext-job");
        CustomExternalProvider provider = ExtensionList.lookupSingleton(CustomExternalProvider.class);
        provider.credentials.clear();
        provider.credentials.add(new UsernamePasswordCredentialsImpl(
                CredentialsScope.GLOBAL, "ext-secret", "External", "u", "p"));

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.restrict(CustomExternalProvider.class.getName(), "ext-secret");

        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "ext-secret", StandardUsernamePasswordCredentials.class, job, ACL.SYSTEM2, List.of()));

        config.approve(CustomExternalProvider.class.getName(), "ext-secret", job.getFullName());
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "ext-secret", StandardUsernamePasswordCredentials.class, job, ACL.SYSTEM2, List.of()));
    }

    @Test
    void concurrentApproveRevokeRenameDeleteAndLookupsLoseZeroUpdates(JenkinsRule r) throws Exception {
        FreeStyleProject job = r.createFreeStyleProject("concurrent-job");
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "conc-cred", "Concurrent", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.restrict("conc-cred");

        int approveWorkers = 4;
        int itemsPerWorker = 25;
        int readerThreads = 4;
        CountDownLatch startLatch = new CountDownLatch(1);
        ExecutorService executor = Executors.newFixedThreadPool(approveWorkers + readerThreads + 2);
        List<Future<?>> futures = new ArrayList<>();
        Set<String> expectedItems = new HashSet<>();

        try {
            // Concurrent writers adding disjoint items — none of these approvals may be lost!
            for (int w = 0; w < approveWorkers; w++) {
                final int workerId = w;
                for (int i = 0; i < itemsPerWorker; i++) {
                    expectedItems.add("worker-" + workerId + "/job-" + i);
                }
                futures.add(executor.submit(() -> {
                    startLatch.await();
                    for (int i = 0; i < itemsPerWorker; i++) {
                        config.approve("conc-cred", "worker-" + workerId + "/job-" + i);
                    }
                    return null;
                }));
            }

            // Concurrent approve/revoke/rename/delete on separate scratch paths
            futures.add(executor.submit(() -> {
                startLatch.await();
                for (int i = 0; i < 40; i++) {
                    String tmp = "scratch/job-" + i;
                    config.approve("conc-cred", tmp);
                    config.onItemLocationChanged(tmp, tmp + "-moved");
                    config.onItemDeleted(tmp + "-moved");
                }
                return null;
            }));

            // Concurrent readers performing full CredentialsProvider lookups
            for (int t = 0; t < readerThreads; t++) {
                futures.add(executor.submit(() -> {
                    startLatch.await();
                    for (int i = 0; i < 80; i++) {
                        CredentialsProvider.lookupCredentialsInItem(
                                StandardUsernamePasswordCredentials.class, job, ACL.SYSTEM2, List.of());
                        CredentialsProvider.findCredentialByIdInItem(
                                "conc-cred", StandardUsernamePasswordCredentials.class, job, ACL.SYSTEM2, List.of());
                        config.getRestrictions();
                        config.getPendingApprovals();
                    }
                    return null;
                }));
            }

            startLatch.countDown();
            for (Future<?> future : futures) {
                future.get(60, TimeUnit.SECONDS);
            }
        } finally {
            executor.shutdownNow();
            assertTrue(executor.awaitTermination(15, TimeUnit.SECONDS));
        }

        // Assert ZERO lost updates across all concurrent approve workers
        for (String expected : expectedItems) {
            assertTrue(config.isApproved(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "conc-cred", expected),
                    "Lost concurrent approval for " + expected);
        }
    }

    @SuppressWarnings("rawtypes")
    @TestExtension("externalCredentialsProviderFilteredByProviderKey")
    public static class CustomExternalProvider extends CredentialsProvider {

        final List<Credentials> credentials = new CopyOnWriteArrayList<>();

        @NonNull
        @Override
        public <C extends Credentials> List<C> getCredentialsInItemGroup(@NonNull Class<C> type,
                                                                         @Nullable ItemGroup itemGroup,
                                                                         @Nullable Authentication authentication,
                                                                         @NonNull List<DomainRequirement> domainRequirements) {
            if (!ACL.SYSTEM2.equals(authentication)) {
                return Collections.emptyList();
            }
            List<C> result = new ArrayList<>();
            for (Credentials c : credentials) {
                if (type.isInstance(c)) {
                    result.add(type.cast(c));
                }
            }
            return result;
        }
    }
}
