package com.cloudbees.plugins.credentials.casc;

import com.cloudbees.plugins.credentials.CredentialsApprovalConfiguration;
import com.cloudbees.plugins.credentials.CredentialsApprovalConfiguration.ApprovedItem;
import com.cloudbees.plugins.credentials.CredentialsApprovalConfiguration.CredentialRestriction;
import io.jenkins.plugins.casc.ConfigurationContext;
import io.jenkins.plugins.casc.ConfiguratorRegistry;
import io.jenkins.plugins.casc.misc.ConfiguredWithCode;
import io.jenkins.plugins.casc.misc.JenkinsConfiguredWithCodeRule;
import io.jenkins.plugins.casc.misc.junit.jupiter.WithJenkinsConfiguredWithCode;
import io.jenkins.plugins.casc.model.CNode;
import org.junit.jupiter.api.Test;

import static io.jenkins.plugins.casc.misc.Util.toYamlString;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;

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
}
