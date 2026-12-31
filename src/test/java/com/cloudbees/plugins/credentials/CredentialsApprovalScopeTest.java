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
import com.cloudbees.hudson.plugins.folder.properties.FolderCredentialsProvider;
import com.cloudbees.plugins.credentials.CredentialsApprovalConfiguration.ApprovedItem;
import com.cloudbees.plugins.credentials.CredentialsApprovalConfiguration.CredentialRestriction;
import com.cloudbees.plugins.credentials.CredentialsApprovalConfiguration.PendingApproval;
import com.cloudbees.plugins.credentials.common.StandardUsernameListBoxModel;
import com.cloudbees.plugins.credentials.common.StandardUsernamePasswordCredentials;
import com.cloudbees.plugins.credentials.domains.Domain;
import com.cloudbees.plugins.credentials.domains.DomainRequirement;
import com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import edu.umd.cs.findbugs.annotations.Nullable;
import hudson.ExtensionList;
import hudson.Launcher;
import hudson.cli.CLICommandInvoker;
import hudson.model.AbstractBuild;
import hudson.model.Action;
import hudson.model.BuildListener;
import hudson.model.Cause;
import hudson.model.Descriptor;
import hudson.model.FreeStyleBuild;
import hudson.model.FreeStyleProject;
import hudson.model.Item;
import hudson.model.ItemGroup;
import hudson.model.Items;
import hudson.model.Result;
import hudson.model.TaskListener;
import hudson.security.ACL;
import hudson.tasks.BuildStepDescriptor;
import hudson.tasks.Builder;
import hudson.util.ListBoxModel;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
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
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import jenkins.model.Jenkins;
import jenkins.model.TransientActionFactory;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;
import org.htmlunit.FailingHttpStatusCodeException;
import org.htmlunit.HttpMethod;
import org.htmlunit.WebRequest;
import org.htmlunit.html.HtmlForm;
import org.htmlunit.html.HtmlOption;
import org.htmlunit.html.HtmlPage;
import org.htmlunit.html.HtmlSelect;
import org.htmlunit.util.NameValuePair;
import org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition;
import org.jenkinsci.plugins.workflow.job.WorkflowJob;
import org.jenkinsci.plugins.workflow.job.WorkflowRun;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.MockAuthorizationStrategy;
import org.jvnet.hudson.test.TestExtension;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.kohsuke.stapler.AncestorInPath;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.HttpResponse;
import org.kohsuke.stapler.HttpResponses;
import org.kohsuke.stapler.QueryParameter;
import org.springframework.security.core.Authentication;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@WithJenkins
class CredentialsApprovalScopeTest {

    // -------------------------------------------------------------------------
    // Core enforcement & downgrade-safe XML
    // -------------------------------------------------------------------------

    @Test
    void restrictedGlobalCredentialEnforcesApprovalAndPreservesDowngradeSafeXml(JenkinsRule r) throws Exception {
        FreeStyleProject jobA = r.createFreeStyleProject("job-a");
        FreeStyleProject jobB = r.createFreeStyleProject("job-b");

        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "prod-deploy", "Prod Deploy", "deploy", "s3cr3t"));
        SystemCredentialsProvider.getInstance().save();

        String credentialsXml = Files.readString(SystemCredentialsProvider.getConfigFile().getFile().toPath());
        assertThat(credentialsXml, containsString("<scope>GLOBAL</scope>"));

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);

        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "prod-deploy", StandardUsernamePasswordCredentials.class, jobA, ACL.SYSTEM2, List.of()));

        config.restrict("prod-deploy");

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

        assertTrue(config.approve("prod-deploy", jobA.getFullName()));
        assertFalse(config.approve("prod-deploy", jobA.getFullName()));

        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "prod-deploy", StandardUsernamePasswordCredentials.class, jobA, ACL.SYSTEM2, List.of()));
        assertThat(CredentialsProvider.lookupCredentialsInItem(
                StandardUsernamePasswordCredentials.class, jobA, ACL.SYSTEM2, List.of()), hasSize(1));
        assertThat(CredentialsProvider.listCredentialsInItem(
                StandardUsernamePasswordCredentials.class, jobA, ACL.SYSTEM2, List.of(), CredentialsMatchers.always()),
                hasSize(1));

        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "prod-deploy", StandardUsernamePasswordCredentials.class, jobB, ACL.SYSTEM2, List.of()));

        assertTrue(config.revoke("prod-deploy", jobA.getFullName()));
        assertTrue(config.isRestricted(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "prod-deploy"));
        assertThat(CredentialsProvider.lookupCredentialsInItem(
                StandardUsernamePasswordCredentials.class, jobA, ACL.SYSTEM2, List.of()), empty());
    }

    // -------------------------------------------------------------------------
    // Probe 1: Pre-approval rename updates declarative store & blocks reuse
    // -------------------------------------------------------------------------

    @Test
    void preApprovedItemRenameUpdatesDeclarativeAndBlocksOldNameReuse(JenkinsRule r) throws Exception {
        FreeStyleProject app = r.createFreeStyleProject("app");
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "prod-secret", "Prod", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.setRestrictions(List.of(new CredentialRestriction(
                CredentialsApprovalConfiguration.DEFAULT_PROVIDER,
                "",
                "prod-secret",
                List.of(new ApprovedItem("app")))));

        assertThat(CredentialsProvider.lookupCredentialsInItem(
                StandardUsernamePasswordCredentials.class, app, ACL.SYSTEM2, List.of()), hasSize(1));

        app.renameTo("app-renamed");
        FreeStyleProject newApp = r.createFreeStyleProject("app");

        assertThat("Renamed job must keep its pre-approval",
                CredentialsProvider.lookupCredentialsInItem(
                        StandardUsernamePasswordCredentials.class, app, ACL.SYSTEM2, List.of()),
                hasSize(1));
        assertThat("Newly created job reusing the old name must NOT inherit the pre-approval",
                CredentialsProvider.lookupCredentialsInItem(
                        StandardUsernamePasswordCredentials.class, newApp, ACL.SYSTEM2, List.of()),
                empty());
    }

    // -------------------------------------------------------------------------
    // Probe 2: Pre-approval delete purges declarative store & blocks reuse
    // -------------------------------------------------------------------------

    @Test
    void preApprovedItemDeletePurgesDeclarativeAndBlocksNameReuse(JenkinsRule r) throws Exception {
        FreeStyleProject app = r.createFreeStyleProject("app");
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "del-secret", "Del", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.setRestrictions(List.of(new CredentialRestriction(
                CredentialsApprovalConfiguration.DEFAULT_PROVIDER,
                "",
                "del-secret",
                List.of(new ApprovedItem("app")))));

        assertThat(CredentialsProvider.lookupCredentialsInItem(
                StandardUsernamePasswordCredentials.class, app, ACL.SYSTEM2, List.of()), hasSize(1));

        app.delete();
        assertTrue(config.isRestricted(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "del-secret"),
                "Deleting the approved item must keep the credential itself restricted");
        assertThat(config.getRestrictions().get(0).getApprovedItems(), empty());

        FreeStyleProject recreated = r.createFreeStyleProject("app");
        assertThat("Recreated job reusing deleted name must NOT inherit old pre-approval",
                CredentialsProvider.lookupCredentialsInItem(
                        StandardUsernamePasswordCredentials.class, recreated, ACL.SYSTEM2, List.of()),
                empty());
    }

    // -------------------------------------------------------------------------
    // Probe 3: lookupCredentialsInItemGroup(Jenkins) ignores HTTP request
    // -------------------------------------------------------------------------

    @Test
    void lookupInItemGroupJenkinsReturnsZeroOutsideAndDuringHttpRequest(JenkinsRule r) throws Exception {
        FreeStyleProject approved = r.createFreeStyleProject("approved");
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "req-secret", "Req", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.setRestrictions(List.of(new CredentialRestriction(
                CredentialsApprovalConfiguration.DEFAULT_PROVIDER,
                "",
                "req-secret",
                List.of(new ApprovedItem(approved.getFullName())))));

        // Outside an HTTP request
        assertThat(CredentialsProvider.lookupCredentialsInItemGroup(
                StandardUsernamePasswordCredentials.class, r.jenkins, ACL.SYSTEM2, List.of()), empty());

        // Inside a live HTTP request targeting /job/approved/
        JenkinsRule.WebClient wc = r.createWebClient();
        String body = wc.getPage(r.getURL().toURI().resolve("job/approved/probe-root-lookup/").toURL())
                .getWebResponse().getContentAsString().trim();
        assertEquals("0", body,
                "lookupCredentialsInItemGroup(Jenkins) must return 0 even inside an HTTP request to /job/approved/");
    }

    // -------------------------------------------------------------------------
    // Probe 4: Two real Folders with FolderCredentialsProvider stay isolated
    // -------------------------------------------------------------------------

    @Test
    void twoFoldersWithSameCredentialIdAreIsolatedOnRestrictAndDelete(JenkinsRule r) throws Exception {
        Folder teamA = r.jenkins.createProject(Folder.class, "TeamA");
        FreeStyleProject teamAApp = teamA.createProject(FreeStyleProject.class, "app");

        Folder teamB = r.jenkins.createProject(Folder.class, "TeamB");
        FreeStyleProject teamBApp = teamB.createProject(FreeStyleProject.class, "app");
        FreeStyleProject teamBOther = teamB.createProject(FreeStyleProject.class, "other");

        FolderCredentialsProvider folderProvider = ExtensionList.lookupSingleton(FolderCredentialsProvider.class);
        CredentialsStore storeA = folderProvider.getStore(teamA);
        CredentialsStore storeB = folderProvider.getStore(teamB);
        assertNotNull(storeA);
        assertNotNull(storeB);

        UsernamePasswordCredentialsImpl credA = new UsernamePasswordCredentialsImpl(
                CredentialsScope.GLOBAL, "deploy", "TeamA Deploy", "user-a", "p-a");
        UsernamePasswordCredentialsImpl credB = new UsernamePasswordCredentialsImpl(
                CredentialsScope.GLOBAL, "deploy", "TeamB Deploy", "user-b", "p-b");
        storeA.addCredentials(Domain.global(), credA);
        storeB.addCredentials(Domain.global(), credB);

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        String providerName = FolderCredentialsProvider.class.getName();

        // Restrict ONLY TeamB's "deploy" to TeamB/app
        config.setRestrictions(List.of(new CredentialRestriction(
                providerName,
                teamB.getFullName(),
                "deploy",
                List.of(new ApprovedItem(teamBApp.getFullName())))));

        // TeamA is completely unaffected
        StandardUsernamePasswordCredentials resolvedA = CredentialsProvider.findCredentialByIdInItem(
                "deploy", StandardUsernamePasswordCredentials.class, teamAApp, ACL.SYSTEM2, List.of());
        assertNotNull(resolvedA);
        assertEquals("user-a", resolvedA.getUsername());

        // TeamB/app allowed, TeamB/other blocked
        StandardUsernamePasswordCredentials resolvedB = CredentialsProvider.findCredentialByIdInItem(
                "deploy", StandardUsernamePasswordCredentials.class, teamBApp, ACL.SYSTEM2, List.of());
        assertNotNull(resolvedB);
        assertEquals("user-b", resolvedB.getUsername());
        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "deploy", StandardUsernamePasswordCredentials.class, teamBOther, ACL.SYSTEM2, List.of()));

        // Deleting TeamA's "deploy" must NOT affect TeamB's restriction
        assertTrue(storeA.removeCredentials(Domain.global(), credA));
        assertTrue(config.isRestricted(providerName, teamB.getFullName(), "deploy"),
                "Deleting TeamA/deploy must never remove TeamB/deploy restriction");
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "deploy", StandardUsernamePasswordCredentials.class, teamBApp, ACL.SYSTEM2, List.of()));
        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "deploy", StandardUsernamePasswordCredentials.class, teamBOther, ACL.SYSTEM2, List.of()),
                "TeamB/other must remain blocked after deleting TeamA/deploy");
    }

    // -------------------------------------------------------------------------
    // Probe 5: Non-admin credmgr moves restricted credential across domains
    // -------------------------------------------------------------------------

    @Test
    void nonAdminMoveBetweenDomainsPreservesRestriction(JenkinsRule r) throws Exception {
        r.jenkins.setSecurityRealm(r.createDummySecurityRealm());
        r.jenkins.setAuthorizationStrategy(new MockAuthorizationStrategy()
                .grant(Jenkins.ADMINISTER).everywhere().to("admin")
                .grant(Jenkins.READ, CredentialsProvider.VIEW, CredentialsProvider.CREATE,
                        CredentialsProvider.DELETE, CredentialsProvider.UPDATE).everywhere().to("credmgr"));

        Folder teamA = r.jenkins.createProject(Folder.class, "TeamA");
        FreeStyleProject teamAApp = teamA.createProject(FreeStyleProject.class, "app");
        FreeStyleProject teamAOther = teamA.createProject(FreeStyleProject.class, "other");

        CredentialsStore systemStore = CredentialsProvider.lookupStores(r.jenkins).iterator().next();
        Domain targetDomain = new Domain("secondary", "Secondary Domain", List.of());
        assertTrue(systemStore.addDomain(targetDomain));
        UsernamePasswordCredentialsImpl prodDb = new UsernamePasswordCredentialsImpl(
                CredentialsScope.GLOBAL, "prod-db", "Prod DB", "db", "secret");
        assertTrue(systemStore.addCredentials(Domain.global(), prodDb));

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.setRestrictions(List.of(new CredentialRestriction(
                CredentialsApprovalConfiguration.DEFAULT_PROVIDER,
                "",
                "prod-db",
                List.of(new ApprovedItem(teamAApp.getFullName())))));

        // Non-admin credmgr moves prod-db from global (_) to secondary domain via doDoMove
        JenkinsRule.WebClient wc = r.createWebClient();
        wc.withBasicCredentials("credmgr");
        String moveUrl = "credentials/store/system/domain/_/credential/prod-db/doMove?destination="
                + URLEncoder.encode("system/secondary", StandardCharsets.UTF_8);
        WebRequest req = wc.addCrumb(new WebRequest(r.getURL().toURI().resolve(moveUrl).toURL(), HttpMethod.POST));
        req.setAdditionalHeader("Accept", "application/json");
        String jsonResp = wc.getPage(req).getWebResponse().getContentAsString();
        assertThat(jsonResp, containsString("SUCCESS"));

        assertTrue(config.isRestricted(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "prod-db"),
                "Moving a restricted credential across domains must preserve its restriction");
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "prod-db", StandardUsernamePasswordCredentials.class, teamAApp, ACL.SYSTEM2, List.of()));
        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "prod-db", StandardUsernamePasswordCredentials.class, teamAOther, ACL.SYSTEM2, List.of()),
                "TeamA/other must remain blocked after non-admin move between domains");
    }

    // -------------------------------------------------------------------------
    // Probe 6: Duplicate credential ID in two domains
    // -------------------------------------------------------------------------

    @Test
    void duplicateCredentialIdInTwoDomainsKeepsRestrictionUntilLastCopyDeleted(JenkinsRule r) throws Exception {
        FreeStyleProject allowed = r.createFreeStyleProject("allowed");
        FreeStyleProject blocked = r.createFreeStyleProject("blocked");

        CredentialsStore systemStore = CredentialsProvider.lookupStores(r.jenkins).iterator().next();
        Domain otherDomain = new Domain("domain-b", "Domain B", List.of());
        assertTrue(systemStore.addDomain(otherDomain));

        UsernamePasswordCredentialsImpl copy1 = new UsernamePasswordCredentialsImpl(
                CredentialsScope.GLOBAL, "dup-cred", "Copy 1", "u1", "p1");
        UsernamePasswordCredentialsImpl copy2 = new UsernamePasswordCredentialsImpl(
                CredentialsScope.GLOBAL, "dup-cred", "Copy 2", "u2", "p2");
        assertTrue(systemStore.addCredentials(Domain.global(), copy1));
        assertTrue(systemStore.addCredentials(otherDomain, copy2));

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.setRestrictions(List.of(new CredentialRestriction(
                CredentialsApprovalConfiguration.DEFAULT_PROVIDER,
                "",
                "dup-cred",
                List.of(new ApprovedItem(allowed.getFullName())))));

        // Delete first copy -> second copy still exists, restriction must stay
        assertTrue(systemStore.removeCredentials(Domain.global(), copy1));
        assertTrue(config.isRestricted(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "dup-cred"));
        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "dup-cred", StandardUsernamePasswordCredentials.class, blocked, ACL.SYSTEM2, List.of()));
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "dup-cred", StandardUsernamePasswordCredentials.class, allowed, ACL.SYSTEM2, List.of()));

        // Delete last copy -> restriction must now be cleaned up
        assertTrue(systemStore.removeCredentials(otherDomain, copy2));
        assertFalse(config.isRestricted(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "dup-cred"));
    }

    // -------------------------------------------------------------------------
    // Probe 7: Freestyle job config preserves blocked credential (no rebinding)
    // -------------------------------------------------------------------------

    @Test
    void freestyleJobConfigPreservesBlockedCredentialAndPreventsSilentRebinding(JenkinsRule r) throws Exception {
        FreeStyleProject job = r.createFreeStyleProject("bound-job");
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "shared-token", "Shared Token", "s", "p"));
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "prod-db", "Prod DB", "db", "p"));
        SystemCredentialsProvider.getInstance().save();

        job.getBuildersList().add(new CredentialRefBuilder("prod-db"));
        job.save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.restrict("prod-db");

        JenkinsRule.WebClient wc = r.createWebClient();
        HtmlPage page = wc.goTo("job/" + job.getName() + "/configure");
        wc.waitForBackgroundJavaScript(5000);

        HtmlForm form = page.getFormByName("config");
        HtmlSelect select = form.getSelectByName("_.credentialsId");
        HtmlOption selected = select.getSelectedOptions().get(0);
        assertEquals("prod-db", selected.getValueAttribute(),
                "Blocked credential must stay selected on load rather than silently rebinding");
        assertThat(selected.getText(), containsString("needs approval"));

        // Submit unchanged -> must keep prod-db, never rebind to shared-token
        r.submit(form);
        CredentialRefBuilder saved = job.getBuildersList().get(CredentialRefBuilder.class);
        assertNotNull(saved);
        assertEquals("prod-db", saved.getCredentialsId(),
                "Saving job config unchanged must not silently rebind to shared-token");

        // Also verify ListBoxModel.includeCurrentValue() displays "needs approval" label
        ListBoxModel model = new StandardUsernameListBoxModel()
                .includeAs(ACL.SYSTEM2, job, StandardUsernamePasswordCredentials.class)
                .includeCurrentValue("prod-db");
        ListBoxModel.Option prodOption = model.stream()
                .filter(o -> "prod-db".equals(o.value))
                .findFirst()
                .orElse(null);
        assertNotNull(prodOption);
        assertThat(prodOption.name, containsString("needs approval"));
    }

    @Test
    void configPageRoundTripPreservesSpecialCharactersAndUnchangedSaves(JenkinsRule r) throws Exception {
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "special-cred", "Special", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);

        String specialItem = "team,one/job=alpha#1";
        config.setRestrictions(List.of(new CredentialRestriction(
                CredentialsApprovalConfiguration.DEFAULT_PROVIDER,
                "",
                "special-cred",
                List.of(new ApprovedItem("plain-job"), new ApprovedItem(specialItem)))));

        JenkinsRule.WebClient wc = r.createWebClient();
        HtmlPage page = wc.goTo("configureCredentials");
        wc.waitForBackgroundJavaScript(3000);
        String renderedText = page.asNormalizedText();
        assertThat("Config page must render human-readable store label, never raw provider class name",
                renderedText, not(containsString(SystemCredentialsProvider.ProviderImpl.class.getName())));

        HtmlForm form = page.getFormByName("config");
        r.submit(form);

        assertThat(config.getRestrictions(), hasSize(1));
        CredentialRestriction saved = config.getRestrictions().get(0);
        assertEquals("special-cred", saved.getCredentialId());
        assertEquals(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, saved.getProvider());
        assertThat(saved.getApprovedItems().stream().map(ApprovedItem::getFullName).toList(),
                contains("plain-job", specialItem));
        assertTrue(config.isApproved(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "special-cred", specialItem));
    }

    // -------------------------------------------------------------------------
    // Probe 8: Blocked build records action + distinct exception + job-level UX
    // -------------------------------------------------------------------------

    @Test
    void blockedBuildRecordsNeedsApprovalActionAndJobApprovalUx(JenkinsRule r) throws Exception {
        r.jenkins.setSecurityRealm(r.createDummySecurityRealm());
        r.jenkins.setAuthorizationStrategy(new MockAuthorizationStrategy()
                .grant(Jenkins.ADMINISTER).everywhere().to("admin")
                .grant(Jenkins.READ, Item.READ).everywhere().to("viewer"));

        Folder teamA = r.jenkins.createProject(Folder.class, "TeamA");
        FreeStyleProject other = teamA.createProject(FreeStyleProject.class, "other");
        other.getBuildersList().add(new FindCredentialBuilder("build-secret"));
        other.save();

        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "build-secret", "Build Secret", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.restrict("build-secret");

        FreeStyleBuild build = other.scheduleBuild2(0, new Cause.UserIdCause("alice")).get();
        r.assertBuildStatus(Result.FAILURE, build);
        r.assertLogContains("requires administrator approval", build);
        r.assertLogNotContains("Could not find credentials", build);

        // Action attached to Run
        CredentialApprovalRequiredAction runAction = build.getAction(CredentialApprovalRequiredAction.class);
        assertNotNull(runAction, "Blocked build must attach CredentialApprovalRequiredAction");
        assertThat(runAction.getBlockedCredentials(), hasSize(1));
        assertEquals("build-secret", runAction.getBlockedCredentials().get(0).getCredentialId());
        assertEquals("alice", runAction.getBlockedCredentials().get(0).getRequester());

        // Pending request records requester + build info
        assertThat(config.getPendingApprovals(), hasSize(1));
        PendingApproval pending = config.getPendingApprovals().get(0);
        assertEquals("alice", pending.getRequester());
        assertEquals(build.getUrl(), pending.getBuildUrl());

        // Visible on build page text without raw Java class names
        JenkinsRule.WebClient adminWc = r.createWebClient();
        adminWc.withBasicCredentials("admin");
        HtmlPage buildPage = adminWc.goTo(build.getUrl());
        String buildText = buildPage.asNormalizedText();
        assertThat(buildText, containsString("Credential approval required"));
        assertThat(buildText, containsString("build-secret"));
        assertThat(buildText, not(containsString(SystemCredentialsProvider.ProviderImpl.class.getName())));

        // Visible on job-level /credential-approvals/ page
        String jobApprovalsUrl = other.getUrl() + "credential-approvals/";
        HtmlPage jobPage = adminWc.goTo(jobApprovalsUrl);
        String jobPageText = jobPage.asNormalizedText();
        assertThat(jobPageText, containsString("build-secret"));
        assertThat(jobPageText, containsString("alice"));
        assertThat(jobPageText, not(containsString(SystemCredentialsProvider.ProviderImpl.class.getName())));

        // Approve at job level
        String approveUrl = jobApprovalsUrl + "approvePending?provider="
                + CredentialsApprovalConfiguration.DEFAULT_PROVIDER
                + "&storeContext=&credentialId=build-secret&itemFullName="
                + URLEncoder.encode(other.getFullName(), StandardCharsets.UTF_8);
        WebRequest approveReq = adminWc.addCrumb(new WebRequest(r.getURL().toURI().resolve(approveUrl).toURL(), HttpMethod.POST));
        assertEquals(HttpURLConnection.HTTP_OK, adminWc.getPage(approveReq).getWebResponse().getStatusCode());
        assertThat(config.getPendingApprovals(), empty());

        // Subsequent build succeeds
        FreeStyleBuild secondBuild = r.buildAndAssertSuccess(other);
        r.assertLogContains("RESOLVED:build-secret", secondBuild);

        // Revoke at job level -> next build requires approval again
        String revokeUrl = jobApprovalsUrl + "revokeApproval?provider="
                + CredentialsApprovalConfiguration.DEFAULT_PROVIDER
                + "&storeContext=&credentialId=build-secret&itemFullName="
                + URLEncoder.encode(other.getFullName(), StandardCharsets.UTF_8);
        WebRequest revokeReq = adminWc.addCrumb(new WebRequest(r.getURL().toURI().resolve(revokeUrl).toURL(), HttpMethod.POST));
        assertEquals(HttpURLConnection.HTTP_OK, adminWc.getPage(revokeReq).getWebResponse().getStatusCode());

        FreeStyleBuild thirdBuild = other.scheduleBuild2(0).get();
        r.assertBuildStatus(Result.FAILURE, thirdBuild);
        r.assertLogContains("requires administrator approval", thirdBuild);
    }

    // -------------------------------------------------------------------------
    // Probe 9: Stale config form & job save do not clobber runtime approvals
    // -------------------------------------------------------------------------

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
                "",
                "stale-cred",
                List.of(new ApprovedItem(preApprovedJob.getFullName())))));

        JenkinsRule.WebClient wc = r.createWebClient();
        HtmlPage stalePage = wc.goTo("configureCredentials");
        HtmlForm staleForm = stalePage.getFormByName("config");

        assertTrue(config.approve("stale-cred", runtimeJob.getFullName()));
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "stale-cred", StandardUsernamePasswordCredentials.class, runtimeJob, ACL.SYSTEM2, List.of()));

        r.submit(staleForm);
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "stale-cred", StandardUsernamePasswordCredentials.class, runtimeJob, ACL.SYSTEM2, List.of()),
                "Stale System Config form submit must not clobber runtime approvals");
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "stale-cred", StandardUsernamePasswordCredentials.class, preApprovedJob, ACL.SYSTEM2, List.of()));

        runtimeJob.setDescription("updated job config");
        runtimeJob.save();
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "stale-cred", StandardUsernamePasswordCredentials.class, runtimeJob, ACL.SYSTEM2, List.of()),
                "Saving job config.xml must not affect runtime approvals");
    }

    // -------------------------------------------------------------------------
    // Probe 10: Unreadable XML, missing form section, and invalid inputs fail closed
    // -------------------------------------------------------------------------

    @Test
    void unreadableConfigXmlAndMissingFormSectionFailClosed(JenkinsRule r) throws Exception {
        FreeStyleProject job = r.createFreeStyleProject("fc-job");
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "fc-secret", "FC", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.restrict("fc-secret");

        // 1. POST to configureCredentials/configure omitting the approval section -> preserves restrictions
        JenkinsRule.WebClient wc = r.createWebClient();
        JSONObject emptyPayload = new JSONObject();
        WebRequest req = new WebRequest(
                r.getURL().toURI().resolve("configureCredentials/configure").toURL(), HttpMethod.POST);
        req.setRequestParameters(List.of(new NameValuePair("json", emptyPayload.toString())));
        wc.addCrumb(req);
        wc.getPage(req);
        assertTrue(config.isRestricted(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "fc-secret"),
                "Omitting the approval section in a form POST must preserve existing restrictions");

        // 2. Unknown provider rejected on programmatic restrict (never silently fails open)
        assertThrows(IllegalArgumentException.class,
                () -> config.restrict("com.example.NonExistentProvider", "", "fc-secret"));

        // 3. Invalid/nonexistent credential rejected on form POST (FormException -> HTTP 500/400)
        JSONObject badApprovalSection = new JSONObject()
                .element("restrictionsConfigured", true)
                .element("restrictions", new JSONArray().element(
                        new JSONObject()
                                .element("provider", CredentialsApprovalConfiguration.DEFAULT_PROVIDER)
                                .element("credentialId", "typo-does-not-exist")));
        JSONObject badRoot = new JSONObject()
                .element(config.getJsonSafeClassName(), badApprovalSection);
        WebRequest badReq = new WebRequest(
                r.getURL().toURI().resolve("configureCredentials/configure").toURL(), HttpMethod.POST);
        badReq.setRequestParameters(List.of(new NameValuePair("json", badRoot.toString())));
        wc.addCrumb(badReq);
        assertThrows(FailingHttpStatusCodeException.class, () -> wc.getPage(badReq));
        assertTrue(config.isRestricted(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "fc-secret"));

        // 4. Corrupted declarative config XML fails closed (blocks all lookups)
        Path configXml = r.jenkins.getRootDir().toPath().resolve(CredentialsApprovalConfiguration.class.getName() + ".xml");
        String validXml = Files.readString(configXml);
        Files.writeString(configXml, "<corrupt><unclosed>");
        config.load();
        assertTrue(config.isLoadFailed());
        assertThat("Corrupted config XML must fail closed and return 0 credentials",
                CredentialsProvider.lookupCredentialsInItem(
                        StandardUsernamePasswordCredentials.class, job, ACL.SYSTEM2, List.of()),
                empty());
        assertFalse(config.isApproved(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "fc-secret", job.getFullName()));

        // Restore valid XML
        Files.writeString(configXml, validXml);
        config.load();
        assertFalse(config.isLoadFailed());
        assertTrue(config.isRestricted(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "fc-secret"));

        // 5. Corrupted credentialsApproval.xml preserves previous runtime state without crashing
        assertTrue(config.approve("fc-secret", job.getFullName()));
        Path runtimeXml = CredentialsApprovalState.getConfigFile().getFile().toPath();
        Files.writeString(runtimeXml, "<broken><xml>");
        config.getRuntimeState().load();
        assertTrue(config.isApproved(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "fc-secret", job.getFullName()));
    }

    // -------------------------------------------------------------------------
    // Probe 11: doRejectPending, cap/warning/eviction, expiry, CLI delete cleanup
    // -------------------------------------------------------------------------

    @Test
    void rejectPendingCapEvictionExpiryAndCliFolderDeletionCleanup(JenkinsRule r) throws Exception {
        r.jenkins.setSecurityRealm(r.createDummySecurityRealm());
        r.jenkins.setAuthorizationStrategy(new MockAuthorizationStrategy()
                .grant(Jenkins.ADMINISTER).everywhere().to("admin")
                .grant(Jenkins.READ, Jenkins.SYSTEM_READ).everywhere().to("viewer"));

        FreeStyleProject job = r.createFreeStyleProject("rej-job");
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "rej-cred", "Rej", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.restrict("rej-cred");

        // Trigger pending request
        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "rej-cred", StandardUsernamePasswordCredentials.class, job, ACL.SYSTEM2, List.of()));
        assertThat(config.getPendingApprovals(), hasSize(1));

        String rejectUrl = "descriptorByName/" + CredentialsApprovalConfiguration.class.getName()
                + "/rejectPending?provider=" + CredentialsApprovalConfiguration.DEFAULT_PROVIDER
                + "&storeContext=&credentialId=rej-cred&itemFullName=rej-job";

        JenkinsRule.WebClient adminWc = r.createWebClient();
        adminWc.withBasicCredentials("admin");
        assertEquals(HttpURLConnection.HTTP_BAD_METHOD,
                assertThrows(FailingHttpStatusCodeException.class, () -> adminWc.goTo(rejectUrl)).getStatusCode());

        JenkinsRule.WebClient viewerWc = r.createWebClient();
        viewerWc.withBasicCredentials("viewer");
        WebRequest viewerReq = viewerWc.addCrumb(new WebRequest(r.getURL().toURI().resolve(rejectUrl).toURL(), HttpMethod.POST));
        assertEquals(HttpURLConnection.HTTP_FORBIDDEN,
                assertThrows(FailingHttpStatusCodeException.class, () -> viewerWc.getPage(viewerReq)).getStatusCode());

        WebRequest adminReq = adminWc.addCrumb(new WebRequest(r.getURL().toURI().resolve(rejectUrl).toURL(), HttpMethod.POST));
        assertEquals(HttpURLConnection.HTTP_OK, adminWc.getPage(adminReq).getWebResponse().getStatusCode());
        assertThat(config.getPendingApprovals(), empty());
        assertFalse(config.isApproved(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "rej-cred", "rej-job"));

        // Pending cap warning + oldest eviction
        CredentialsApprovalState state = config.getRuntimeState();
        List<String> warningMessages = new CopyOnWriteArrayList<>();
        Handler logHandler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                if (record.getLevel().intValue() >= Level.WARNING.intValue() && record.getMessage() != null) {
                    warningMessages.add(record.getMessage());
                }
            }

            @Override
            public void flush() {}

            @Override
            public void close() {}
        };
        Logger stateLogger = Logger.getLogger(CredentialsApprovalState.class.getName());
        stateLogger.addHandler(logHandler);
        try {
            state.setMaxPendingApprovals(2);
            state.recordPendingIfAbsent(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "rej-cred", "j1", true, null, null, null);
            Thread.sleep(5);
            state.recordPendingIfAbsent(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "rej-cred", "j2", true, null, null, null);
            Thread.sleep(5);
            state.recordPendingIfAbsent(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "rej-cred", "j3", true, null, null, null);

            List<String> remaining = config.getPendingApprovals().stream().map(PendingApproval::getItemFullName).toList();
            assertThat(remaining, contains("j2", "j3"));
            assertThat(warningMessages, hasItem(containsString("evicting oldest")));

            // Expiry pruning
            state.setPendingExpiryMillis(1);
            Thread.sleep(10);
            state.load();
            assertThat(config.getPendingApprovals(), empty());
        } finally {
            stateLogger.removeHandler(logHandler);
            state.setMaxPendingApprovals(CredentialsApprovalState.DEFAULT_MAX_PENDING_APPROVALS);
            state.setPendingExpiryMillis(CredentialsApprovalState.DEFAULT_PENDING_EXPIRY_MILLIS);
        }

        // CLI delete-credentials cleanup on System store AND real Folder store
        CLICommandInvoker.Result sysCli = new CLICommandInvoker(r, "delete-credentials")
                .asUser("admin")
                .invokeWithArgs("system::system::jenkins", "_", "rej-cred");
        assertEquals(0, sysCli.returnCode(), sysCli.stderr());
        assertFalse(config.isRestricted(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "rej-cred"),
                "CLI delete on system store must clean up restriction");

        Folder folder = r.jenkins.createProject(Folder.class, "CliTeam");
        FolderCredentialsProvider fp = ExtensionList.lookupSingleton(FolderCredentialsProvider.class);
        CredentialsStore fStore = fp.getStore(folder);
        assertNotNull(fStore);
        fStore.addCredentials(Domain.global(),
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "cli-fcred", "Folder", "u", "p"));
        config.restrict(FolderCredentialsProvider.class.getName(), folder.getFullName(), "cli-fcred");
        assertTrue(config.isRestricted(FolderCredentialsProvider.class.getName(), folder.getFullName(), "cli-fcred"));

        String folderStoreId = FolderCredentialsProvider.class.getName() + "::item::" + folder.getFullName();
        CLICommandInvoker.Result folderCli = new CLICommandInvoker(r, "delete-credentials")
                .asUser("admin")
                .invokeWithArgs(folderStoreId, "_", "cli-fcred");
        assertEquals(0, folderCli.returnCode(), folderCli.stderr());
        assertFalse(config.isRestricted(FolderCredentialsProvider.class.getName(), folder.getFullName(), "cli-fcred"),
                "CLI delete on folder store must clean up restriction");
    }

    // -------------------------------------------------------------------------
    // Probe 12: Multibranch extension point & branch delete safety
    // -------------------------------------------------------------------------

    @Test
    void multibranchScopeExtensionPointSupportsParentAndPrIsolation(JenkinsRule r) throws Exception {
        Folder org = r.jenkins.createProject(Folder.class, "org");
        Folder mb = org.createProject(Folder.class, "my-mb-project");
        WorkflowJob mainBranch = mb.createProject(WorkflowJob.class, "main");
        WorkflowJob prBranch = mb.createProject(WorkflowJob.class, "PR-42");

        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "mb-key", "MB Key", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.setRestrictions(List.of(new CredentialRestriction(
                CredentialsApprovalConfiguration.DEFAULT_PROVIDER,
                "",
                "mb-key",
                List.of(new ApprovedItem(mb.getFullName())))));

        // Trusted branch resolves to parent multibranch project -> allowed
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "mb-key", StandardUsernamePasswordCredentials.class, mainBranch, ACL.SYSTEM2, List.of()));
        // Untrusted PR branch sets inheritParentApprovals = false on its own path -> blocked
        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "mb-key", StandardUsernamePasswordCredentials.class, prBranch, ACL.SYSTEM2, List.of()));

        // Deleting a branch job must NEVER delete parent project's approval
        mainBranch.delete();
        assertTrue(config.isApproved(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "mb-key", mb.getFullName()),
                "Deleting a branch job must not delete parent multibranch project approval");
        assertThat(config.getRestrictions().get(0).getApprovedItems().stream().map(ApprovedItem::getFullName).toList(),
                contains(mb.getFullName()));
    }

    // -------------------------------------------------------------------------
    // Probe 13: lookupStores returns unwrapped store preserving identity
    // -------------------------------------------------------------------------

    @Test
    void lookupStoresPreservesIdentityAndDomainsModifiable(JenkinsRule r) throws Exception {
        FreeStyleProject job = r.createFreeStyleProject("store-id-job");
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "wrapped-check", "Check", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsStore expectedRootStore =
                ExtensionList.lookupSingleton(SystemCredentialsProvider.ProviderImpl.class).getStore(r.jenkins);
        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.restrict("wrapped-check");

        CredentialsStore foundForJob = null;
        for (CredentialsStore s : CredentialsProvider.lookupStores(job)) {
            if (s.getContext() == r.jenkins && s.getProvider() instanceof SystemCredentialsProvider.ProviderImpl) {
                foundForJob = s;
                break;
            }
        }
        assertNotNull(foundForJob);
        assertSame(expectedRootStore, foundForJob, "lookupStores must not wrap CredentialsStore in a delegating proxy");
        assertTrue(foundForJob.isDomainsModifiable());
    }

    // -------------------------------------------------------------------------
    // Additional coverage: boundaries, moves, view, external, concurrency
    // -------------------------------------------------------------------------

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
        assertThat(CredentialsProvider.findCredentialByIdInItemGroup(
                "folder-secret", StandardUsernamePasswordCredentials.class, alphaOther, ACL.SYSTEM2, List.of()),
                nullValue());
        assertThat(CredentialsProvider.findCredentialByIdInItem(
                "folder-secret", StandardUsernamePasswordCredentials.class, alphaOtherJob1, ACL.SYSTEM2, List.of()),
                nullValue());
        assertThat(CredentialsProvider.findCredentialByIdInItemGroup(
                "folder-secret", StandardUsernamePasswordCredentials.class, r.jenkins, ACL.SYSTEM2, List.of()),
                nullValue());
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

        job.renameTo("deploy-v2");
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "move-cred", StandardUsernamePasswordCredentials.class, job, ACL.SYSTEM2, List.of()));

        Items.move(job, untrusted);
        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "move-cred", StandardUsernamePasswordCredentials.class, job, ACL.SYSTEM2, List.of()),
                "Moving an item across folders must invalidate its runtime approval");
        assertFalse(config.isApproved(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "move-cred", "untrusted/deploy-v2"));
    }

    @Test
    void viewCredentialsActionFiltersInheritedRestrictedCredentials(JenkinsRule r) throws Exception {
        FreeStyleProject job = r.createFreeStyleProject("view-job");
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "restricted-view", "Restricted", "u", "p"));
        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "open-view", "Open", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);
        config.restrict("restricted-view");

        ViewCredentialsAction rootAction = new ViewCredentialsAction(r.jenkins);
        assertThat(rootAction.getTableEntries().stream().map(ViewCredentialsAction.TableEntry::getId).toList(),
                containsInAnyOrder("restricted-view", "open-view"));

        ViewCredentialsAction jobAction = new ViewCredentialsAction(job);
        assertThat(jobAction.getTableEntries().stream().map(ViewCredentialsAction.TableEntry::getId).toList(),
                contains("open-view"));

        config.approve("restricted-view", job.getFullName());
        assertThat(jobAction.getTableEntries().stream().map(ViewCredentialsAction.TableEntry::getId).toList(),
                containsInAnyOrder("restricted-view", "open-view"));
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
                + "&storeContext=&credentialId=rev-cred&itemFullName=rev-job";

        JenkinsRule.WebClient adminWc = r.createWebClient();
        adminWc.withBasicCredentials("admin");
        assertEquals(HttpURLConnection.HTTP_BAD_METHOD,
                assertThrows(FailingHttpStatusCodeException.class, () -> adminWc.goTo(revokeUrl)).getStatusCode());

        JenkinsRule.WebClient viewerWc = r.createWebClient();
        viewerWc.withBasicCredentials("viewer");
        WebRequest viewerReq = viewerWc.addCrumb(new WebRequest(r.getURL().toURI().resolve(revokeUrl).toURL(), HttpMethod.POST));
        assertEquals(HttpURLConnection.HTTP_FORBIDDEN,
                assertThrows(FailingHttpStatusCodeException.class, () -> viewerWc.getPage(viewerReq)).getStatusCode());
        assertThat(config.getRuntimeApprovals(), hasSize(1));

        WebRequest adminReq = adminWc.addCrumb(new WebRequest(r.getURL().toURI().resolve(revokeUrl).toURL(), HttpMethod.POST));
        assertEquals(HttpURLConnection.HTTP_OK, adminWc.getPage(adminReq).getWebResponse().getStatusCode());
        assertThat(config.getRuntimeApprovals(), empty());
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
        config.restrict(CustomExternalProvider.class.getName(), "", "ext-secret");

        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "ext-secret", StandardUsernamePasswordCredentials.class, job, ACL.SYSTEM2, List.of()));

        config.approve(CustomExternalProvider.class.getName(), "", "ext-secret", job.getFullName());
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

        for (String expected : expectedItems) {
            assertTrue(config.isApproved(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "conc-cred", expected),
                    "Lost concurrent approval for " + expected);
        }
    }

    // -------------------------------------------------------------------------
    // Test helpers & extensions
    // -------------------------------------------------------------------------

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

    @TestExtension("lookupInItemGroupJenkinsReturnsZeroOutsideAndDuringHttpRequest")
    public static class ProbeRootLookupFactory extends TransientActionFactory<FreeStyleProject> {

        @Override
        public Class<FreeStyleProject> type() {
            return FreeStyleProject.class;
        }

        @NonNull
        @Override
        public Collection<? extends Action> createFor(@NonNull FreeStyleProject target) {
            return List.of(new Action() {
                @Override
                public String getIconFileName() {
                    return null;
                }

                @Override
                public String getDisplayName() {
                    return "probe";
                }

                @Override
                public String getUrlName() {
                    return "probe-root-lookup";
                }

                @SuppressWarnings("unused")
                public HttpResponse doIndex() {
                    int count = CredentialsProvider.lookupCredentialsInItemGroup(
                            StandardUsernamePasswordCredentials.class, Jenkins.get(), ACL.SYSTEM2, List.of()).size();
                    return HttpResponses.plainText(String.valueOf(count));
                }
            });
        }
    }

    @TestExtension("multibranchScopeExtensionPointSupportsParentAndPrIsolation")
    public static class TestMultibranchScope extends CredentialsApprovalScope {

        @CheckForNull
        @Override
        public Scope resolve(@NonNull Item item) {
            if (item.getFullName().equals("org/my-mb-project/main")) {
                return new Scope("org/my-mb-project", true);
            }
            if (item.getFullName().equals("org/my-mb-project/PR-42")) {
                return new Scope("org/my-mb-project/PR-42", false);
            }
            return null;
        }
    }

    public static final class CredentialRefBuilder extends Builder {
        private final String credentialsId;

        @DataBoundConstructor
        public CredentialRefBuilder(String credentialsId) {
            this.credentialsId = credentialsId;
        }

        public String getCredentialsId() {
            return credentialsId;
        }

        @TestExtension("freestyleJobConfigPreservesBlockedCredentialAndPreventsSilentRebinding")
        public static final class DescriptorImpl extends BuildStepDescriptor<Builder> {
            @Override
            public boolean isApplicable(Class<? extends hudson.model.AbstractProject> jobType) {
                return true;
            }

            @NonNull
            @Override
            public String getDisplayName() {
                return "Credential Ref Builder";
            }

            // Intentionally matches real credentials-binding's BindingDescriptor.doFillCredentialsIdItems:
            // NO includeCurrentValue() and NO includeEmptyValue().
            public ListBoxModel doFillCredentialsIdItems(@AncestorInPath Item item) {
                return new StandardUsernameListBoxModel()
                        .withAll(CredentialsProvider.lookupCredentialsInItem(
                                StandardUsernamePasswordCredentials.class, item, ACL.SYSTEM2, List.of()));
            }
        }
    }

    public static final class FindCredentialBuilder extends Builder {
        private final String credentialsId;

        public FindCredentialBuilder(String credentialsId) {
            this.credentialsId = credentialsId;
        }

        @Override
        public boolean perform(AbstractBuild<?, ?> build, Launcher launcher, BuildListener listener)
                throws InterruptedException, IOException {
            try {
                StandardUsernamePasswordCredentials cred = CredentialsProvider.findCredentialById(
                        credentialsId, StandardUsernamePasswordCredentials.class, build);
                if (cred == null) {
                    listener.getLogger().println("Could not find credentials with id " + credentialsId);
                    return false;
                }
                listener.getLogger().println("RESOLVED:" + cred.getId());
                return true;
            } catch (CredentialApprovalRequiredException e) {
                listener.getLogger().println(e.getMessage());
                return false;
            }
        }

        @TestExtension("blockedBuildRecordsNeedsApprovalActionAndJobApprovalUx")
        public static final class DescriptorImpl extends BuildStepDescriptor<Builder> {
            @Override
            public boolean isApplicable(Class<? extends hudson.model.AbstractProject> jobType) {
                return true;
            }

            @NonNull
            @Override
            public String getDisplayName() {
                return "Find Credential Builder";
            }
        }
    }
}
