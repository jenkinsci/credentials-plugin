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
import com.cloudbees.plugins.credentials.common.StandardUsernamePasswordCredentials;
import com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl;
import hudson.model.FreeStyleProject;
import hudson.security.ACL;
import java.nio.file.Files;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.jvnet.hudson.test.junit.jupiter.JenkinsSessionExtension;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CredentialsApprovalRestartTest {

    @RegisterExtension
    private final JenkinsSessionExtension sessions = new JenkinsSessionExtension();

    @Test
    void declarativeAndRuntimeApprovalsPersistAcrossJenkinsRestart() throws Throwable {
        sessions.then(r -> {
            Folder team = r.jenkins.createProject(Folder.class, "team-a");
            team.createProject(FreeStyleProject.class, "deploy");
            FreeStyleProject runtimeJob = r.createFreeStyleProject("runtime-approved");
            FreeStyleProject unapproved = r.createFreeStyleProject("unapproved-job");

            SystemCredentialsProvider.getInstance().getCredentials().add(
                    new UsernamePasswordCredentialsImpl(
                            CredentialsScope.GLOBAL, "restart-cred", "Restart Secret", "u", "p"));
            SystemCredentialsProvider.getInstance().save();

            CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
            assertNotNull(config);
            // Declarative pre-approval in GlobalConfiguration XML
            config.setRestrictions(List.of(new CredentialRestriction(
                    CredentialsApprovalConfiguration.DEFAULT_PROVIDER,
                    "",
                    "restart-cred",
                    List.of(new ApprovedItem(team.getFullName())))));
            // Runtime approval in credentialsApproval.xml
            assertTrue(config.approve("restart-cred", runtimeJob.getFullName()));

            // Trigger a pending approval for unapproved-job
            assertNull(CredentialsProvider.findCredentialByIdInItem(
                    "restart-cred", StandardUsernamePasswordCredentials.class, unapproved, ACL.SYSTEM2, List.of()));
            assertThat(config.getPendingApprovals(), hasSize(1));
            assertTrue(Files.exists(r.jenkins.getRootDir().toPath().resolve("credentialsApproval.xml")));
        });

        sessions.then(r -> {
            CredentialsApprovalConfiguration config = CredentialsApprovalConfiguration.get();
            assertNotNull(config);
            assertTrue(config.isRestricted(CredentialsApprovalConfiguration.DEFAULT_PROVIDER, "", "restart-cred"));
            assertThat(config.getRuntimeApprovals(), hasSize(1));
            assertEquals("runtime-approved", config.getRuntimeApprovals().get(0).getItemFullName());
            assertThat(config.getPendingApprovals(), hasSize(1));
            assertEquals("unapproved-job", config.getPendingApprovals().get(0).getItemFullName());

            FreeStyleProject deploy = r.jenkins.getItemByFullName("team-a/deploy", FreeStyleProject.class);
            FreeStyleProject runtimeJob = r.jenkins.getItemByFullName("runtime-approved", FreeStyleProject.class);
            FreeStyleProject unapproved = r.jenkins.getItemByFullName("unapproved-job", FreeStyleProject.class);
            assertNotNull(deploy);
            assertNotNull(runtimeJob);
            assertNotNull(unapproved);

            assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                    "restart-cred", StandardUsernamePasswordCredentials.class, deploy, ACL.SYSTEM2, List.of()));
            assertNotNull(CredentialsProvider.findCredentialByIdInItem(
                    "restart-cred", StandardUsernamePasswordCredentials.class, runtimeJob, ACL.SYSTEM2, List.of()));
            assertNull(CredentialsProvider.findCredentialByIdInItem(
                    "restart-cred", StandardUsernamePasswordCredentials.class, unapproved, ACL.SYSTEM2, List.of()));
        });
    }
}
