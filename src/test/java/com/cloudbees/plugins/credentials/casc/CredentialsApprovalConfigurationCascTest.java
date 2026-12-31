package com.cloudbees.plugins.credentials.casc;

import com.cloudbees.plugins.credentials.CredentialsApprovalConfiguration;
import com.cloudbees.plugins.credentials.CredentialsApprovalConfiguration.ApprovedItem;
import com.cloudbees.plugins.credentials.CredentialsApprovalConfiguration.CredentialRestriction;
import com.cloudbees.plugins.credentials.CredentialsProvider;
import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.SystemCredentialsProvider;
import com.cloudbees.plugins.credentials.common.StandardUsernamePasswordCredentials;
import com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl;
import hudson.model.FreeStyleProject;
import hudson.security.ACL;
import io.jenkins.plugins.casc.ConfigurationAsCode;
import io.jenkins.plugins.casc.ConfigurationContext;
import io.jenkins.plugins.casc.ConfiguratorRegistry;
import io.jenkins.plugins.casc.misc.ConfiguredWithCode;
import io.jenkins.plugins.casc.misc.JenkinsConfiguredWithCodeRule;
import io.jenkins.plugins.casc.misc.junit.jupiter.WithJenkinsConfiguredWithCode;
import io.jenkins.plugins.casc.model.CNode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static io.jenkins.plugins.casc.misc.Util.toYamlString;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@WithJenkinsConfiguredWithCode
class CredentialsApprovalConfigurationCascTest {

    @Test
    @ConfiguredWithCode("credentialsApproval.yaml")
    void importAndExportConfig(JenkinsConfiguredWithCodeRule j) throws Exception {
        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertThat(config, notNullValue());
        assertThat(config.getRestrictions(), hasSize(1));

        CredentialRestriction restriction = config.getRestrictions().get(0);
        assertThat(restriction.getCredentialId(), is("deploy-key"));
        assertThat(restriction.getProvider(), is(CredentialsApprovalConfiguration.DEFAULT_PROVIDER));
        assertThat(restriction.getApprovedItems().stream().map(ApprovedItem::getFullName).toList(),
                contains("team-a", "team,b/job=1#prod"));

        // Export via JCasC and verify YAML contains our restriction and special-character item name
        ConfiguratorRegistry registry = ConfiguratorRegistry.get();
        ConfigurationContext context = new ConfigurationContext(registry);
        CNode exportedNode = ConfigurationAsCodeCategoryRoot.getConfiguration(context).get("credentialsApproval");
        assertThat(exportedNode, notNullValue());

        String exportedYaml = toYamlString(exportedNode);
        assertThat(exportedYaml, containsString("credentialId: \"deploy-key\""));
        assertThat(exportedYaml, containsString("fullName: \"team-a\""));
        assertThat(exportedYaml, containsString("fullName: \"team,b/job=1#prod\""));
    }

    @Test
    @ConfiguredWithCode("credentialsApproval.yaml")
    void jcascReloadDoesNotClobberRuntimeApprovals(JenkinsConfiguredWithCodeRule j, @TempDir Path tempDir)
            throws Exception {
        FreeStyleProject preApprovedJob = j.createFreeStyleProject("team-a");
        FreeStyleProject runtimeApprovedJob = j.createFreeStyleProject("runtime-job");
        FreeStyleProject newlyPreApprovedJob = j.createFreeStyleProject("new-casc-job");

        SystemCredentialsProvider.getInstance().getCredentials().add(
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "deploy-key", "Deploy", "u", "p"));
        SystemCredentialsProvider.getInstance().save();

        CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
        assertNotNull(config);

        // Pre-approved via JCasC succeeds; non-approved is blocked and queued as pending
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "deploy-key", StandardUsernamePasswordCredentials.class, preApprovedJob, ACL.SYSTEM2, List.of()));
        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "deploy-key", StandardUsernamePasswordCredentials.class, runtimeApprovedJob, ACL.SYSTEM2, List.of()));
        assertThat(config.getPendingApprovals(), hasSize(1));

        // Grant runtime approval via approvePending -> persisted to credentialsApproval.xml
        assertTrue(config.approvePending(
                CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "deploy-key", runtimeApprovedJob.getFullName()));
        assertThat(config.getPendingApprovals(), empty());
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "deploy-key", StandardUsernamePasswordCredentials.class, runtimeApprovedJob, ACL.SYSTEM2, List.of()));

        // Reload identical JCasC YAML -> runtime approval MUST survive intact
        Path identicalYaml = tempDir.resolve("identical.yaml");
        Files.writeString(identicalYaml, """
                globalCredentialsConfiguration:
                  credentialsApproval:
                    restrictions:
                      - credentialId: "deploy-key"
                        approvedItems:
                          - fullName: "team-a"
                          - fullName: "team,b/job=1#prod"
                """);
        ConfigurationAsCode.get().configure(identicalYaml.toUri().toString());

        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "deploy-key", StandardUsernamePasswordCredentials.class, preApprovedJob, ACL.SYSTEM2, List.of()));
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "deploy-key", StandardUsernamePasswordCredentials.class, runtimeApprovedJob, ACL.SYSTEM2, List.of()));

        // Reload UPDATED JCasC YAML (removes team-a, adds new-casc-job)
        // -> JCasC changes take effect AND runtime approval STILL survives intact!
        Path updatedYaml = tempDir.resolve("updated.yaml");
        Files.writeString(updatedYaml, """
                globalCredentialsConfiguration:
                  credentialsApproval:
                    restrictions:
                      - credentialId: "deploy-key"
                        approvedItems:
                          - fullName: "new-casc-job"
                """);
        ConfigurationAsCode.get().configure(updatedYaml.toUri().toString());

        assertNull(CredentialsProvider.findCredentialByIdInItem(
                "deploy-key", StandardUsernamePasswordCredentials.class, preApprovedJob, ACL.SYSTEM2, List.of()),
                "Item removed from JCasC pre-approvals should now be blocked");
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "deploy-key", StandardUsernamePasswordCredentials.class, newlyPreApprovedJob, ACL.SYSTEM2, List.of()),
                "Item added in JCasC pre-approvals should now be allowed");
        assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                "deploy-key", StandardUsernamePasswordCredentials.class, runtimeApprovedJob, ACL.SYSTEM2, List.of()),
                "Runtime approval in credentialsApproval.xml must survive JCasC reload");

        // Verify credentialsApproval.xml exists separately from GlobalConfiguration XML
        assertTrue(Files.exists(j.jenkins.getRootDir().toPath().resolve("credentialsApproval.xml")));
    }
}
