package com.cloudbees.plugins.credentials;

import com.cloudbees.plugins.credentials.domains.Domain;
import com.cloudbees.plugins.credentials.impl.CertificateCredentialsImpl;
import com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl;
import org.htmlunit.WebResponse;
import hudson.ExtensionList;
import hudson.Util;
import hudson.model.Items;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import jakarta.servlet.http.HttpServletResponse;

import net.sf.json.JSONObject;
import org.apache.commons.lang3.StringUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.jvnet.hudson.test.JenkinsRule;
import org.jvnet.hudson.test.junit.jupiter.WithJenkins;
import org.jvnet.hudson.test.Issue;
import org.xmlunit.matchers.CompareMatcher;

import static com.cloudbees.plugins.credentials.XmlMatchers.isSimilarToIgnoringPrivateAttrs;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.emptyString;
import static org.hamcrest.Matchers.hasProperty;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

@WithJenkins
class CredentialsStoreActionTest {

    private JenkinsRule j;
    private SystemCredentialsProvider.ProviderImpl system;
    private CredentialsStore systemStore;

    @BeforeEach
    void setUp(JenkinsRule j) {
        this.j = j;
        system = ExtensionList.lookup(CredentialsProvider.class).get(SystemCredentialsProvider.ProviderImpl.class);
        systemStore = system.getStore(j.getInstance());
    }

    @Test
    void smokes() throws Exception {
        List<Domain> domainList = new ArrayList<>(systemStore.getDomains());
        domainList.remove(Domain.global());
        for (Domain d : domainList) {
            systemStore.removeDomain(d);
        }

        List<Credentials> credentialsList = new ArrayList<>(systemStore.getCredentials(Domain.global()));
        for (Credentials c : credentialsList) {
            systemStore.removeCredentials(Domain.global(), c);
        }

        JenkinsRule.WebClient wc = j.createWebClient();
        WebResponse response = wc.goTo("credentials/store/system/api/xml?depth=5", "application/xml").getWebResponse();
        assertThat(response.getContentAsString(), isSimilarToIgnoringPrivateAttrs("<userFacingAction>"
                + "<domains>"
                + "<_>"
                + "<description>"
                + "Credentials that should be available everywhere."
                + "</description>"
                + "<displayName>Global</displayName>"
                + "<fullDisplayName>System » Global</fullDisplayName>"
                + "<fullName>system/_</fullName>"
                + "<global>true</global>"
                + "<urlName>_</urlName>"
                + "</_>"
                + "</domains>"
                + "</userFacingAction>").ignoreWhitespace().ignoreComments());

        Random entropy = new Random();
        String domainName = "test" + entropy.nextInt();
        String domainDescription = "test description " + entropy.nextLong();
        String credentialId = "test-id-" + entropy.nextInt();
        String credentialDescription = "test-account-" + entropy.nextInt();
        String credentialUsername = "test-user-" + entropy.nextInt();
        systemStore.addDomain(new Domain(domainName, domainDescription, Collections.emptyList()),
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, credentialId,
                        credentialDescription, credentialUsername, "test-secret"));
        response = wc.goTo("credentials/store/system/api/xml?depth=5", "application/xml").getWebResponse();
        assertThat(response.getContentAsString(), isSimilarToIgnoringPrivateAttrs("<userFacingAction>"
                + "<domains>"
                + "<_>"
                + "<description>"
                + "Credentials that should be available everywhere."
                + "</description>"
                + "<displayName>Global</displayName>"
                + "<fullDisplayName>System » Global</fullDisplayName>"
                + "<fullName>system/_</fullName>"
                + "<global>true</global>"
                + "<urlName>_</urlName>"
                + "</_>"
                + "<" + domainName + ">"
                + "<credential>"
                + "<description>" + credentialDescription + "</description>"
                + "<displayName>" + credentialUsername + "/****** (" + credentialDescription + ")</displayName>"
                + "<fullName>system/" + domainName + "/" + credentialId + "</fullName>"
                + "<id>" + credentialId + "</id>"
                + "<typeName>Username with password</typeName>"
                + "</credential>"
                + "<description>"
                + domainDescription
                + "</description>"
                + "<displayName>" + domainName + "</displayName>"
                + "<fullDisplayName>System » " + domainName + "</fullDisplayName>"
                + "<fullName>system/" + domainName + "</fullName>"
                + "<global>false</global>"
                + "<urlName>" + domainName + "</urlName>"
                + "</" + domainName + ">"
                + "</domains>"
                + "</userFacingAction>").ignoreComments().ignoreWhitespace());
    }

    @Test
    void restCRUDSmokes() throws Exception {
        JenkinsRule.WebClient wc = j.createWebClient();
        j.getInstance().setCrumbIssuer(null);
        assertThat(systemStore.getDomainByName("smokes"), nullValue());
        // create domain
        HttpURLConnection con =
                postCreateByXml(systemStore, """
                        <com.cloudbees.plugins.credentials.domains.Domain>
                          <name>smokes</name>
                        </com.cloudbees.plugins.credentials.domains.Domain>""");
        assertThat(con.getResponseCode(), is(200));
        assertThat(Items.XSTREAM2.toXML(systemStore.getDomainByName("smokes")), CompareMatcher.isIdenticalTo(
		        """
                        <com.cloudbees.plugins.credentials.domains.Domain>
                          <name>smokes</name>
                        </com.cloudbees.plugins.credentials.domains.Domain>""").ignoreWhitespace().ignoreComments());

        // read domain
        WebResponse response = wc.goTo("credentials/store/system/domain/smokes/config.xml", "application/xml").getWebResponse();
        assertThat(response.getContentAsString(), CompareMatcher.isIdenticalTo(
		        """
                        <com.cloudbees.plugins.credentials.domains.Domain>
                          <name>smokes</name>
                        </com.cloudbees.plugins.credentials.domains.Domain>""").ignoreWhitespace().ignoreComments());

        // update domain
        con = postConfigDotXml(systemStore, "smokes", """
                <com.cloudbees.plugins.credentials.domains.Domain>
                  <name>smokes</name>
                <specifications>
                <com.cloudbees.plugins.credentials.domains.HostnameSpecification>
                <includes>smokes.example.com</includes>
                <excludes/>
                </com.cloudbees.plugins.credentials.domains.HostnameSpecification>
                </specifications>
                </com.cloudbees.plugins.credentials.domains.Domain>""");
        assertThat(con.getResponseCode(), is(200));
        assertThat(Items.XSTREAM2.toXML(systemStore.getDomainByName("smokes")), CompareMatcher.isIdenticalTo(
		        """
                        <com.cloudbees.plugins.credentials.domains.Domain>
                          <name>smokes</name>
                        <specifications>
                        <com.cloudbees.plugins.credentials.domains.HostnameSpecification>
                        <includes>smokes.example.com</includes>
                        <excludes/>
                        </com.cloudbees.plugins.credentials.domains.HostnameSpecification>
                        </specifications>
                        </com.cloudbees.plugins.credentials.domains.Domain>""").ignoreWhitespace().ignoreComments());

        // create credential
        con = postCreateByXml(systemStore, "smokes",
		        """
                        <com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>
                          <scope>GLOBAL</scope>
                          <id>smokey-id</id>
                          <description>created from xml</description>
                          <username>example-com-deployer</username>
                          <usernameSecret>false</usernameSecret>
                          <password>super-secret</password>
                        </com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>""");
        assertThat(con.getResponseCode(), is(200));
        List<Credentials> credentials = systemStore.getCredentials(systemStore.getDomainByName("smokes"));
        assertThat(credentials, notNullValue());
        Credentials cred = credentials.isEmpty() ? null : credentials.get(0);
        assertThat(cred, instanceOf(UsernamePasswordCredentialsImpl.class));
        UsernamePasswordCredentialsImpl c = (UsernamePasswordCredentialsImpl) cred;
        assertThat(c.getScope(), is(CredentialsScope.GLOBAL));
        assertThat(c.getId(), is("smokey-id"));
        assertThat(c.getDescription(), is("created from xml"));
        assertThat(c.getUsername(), is("example-com-deployer"));
        assertThat(c.getPassword().getPlainText(), is("super-secret"));

        // read credential
        response = wc.goTo("credentials/store/system/domain/smokes/credential/smokey-id/config.xml", "application/xml").getWebResponse();
        assertThat(response.getContentAsString(), CompareMatcher.isIdenticalTo(
		        """
                        <com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>
                          <scope>GLOBAL</scope>
                          <id>smokey-id</id>
                          <description>created from xml</description>
                          <username>example-com-deployer</username>
                          <password><secret-redacted/></password>
                          <usernameSecret>false</usernameSecret>
                        </com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>""").ignoreWhitespace().ignoreComments());

        // update credentials
        con = postConfigDotXml(systemStore, "smokes", "smokey-id",
		        """
                        <com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>
                          <scope>SYSTEM</scope>
                          <id>smokey-id</id>
                          <description>updated by xml</description>
                          <username>example-org-deployer</username>
                          <usernameSecret>false</usernameSecret>
                          <password>super-duper-secret</password>
                        </com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>""");
        assertThat(con.getResponseCode(), is(200));
        credentials = systemStore.getCredentials(systemStore.getDomainByName("smokes"));
        assertThat(credentials, notNullValue());
        cred = credentials.isEmpty() ? null : credentials.get(0);
        assertThat(cred, instanceOf(UsernamePasswordCredentialsImpl.class));
        c = (UsernamePasswordCredentialsImpl) cred;
        assertThat(c.getScope(), is(CredentialsScope.SYSTEM));
        assertThat(c.getId(), is("smokey-id"));
        assertThat(c.getDescription(), is("updated by xml"));
        assertThat(c.getUsername(), is("example-org-deployer"));
        assertThat(c.getPassword().getPlainText(), is("super-duper-secret"));

        // delete credentials
        con = deleteConfigDotXml(systemStore, "smokes", "smokey-id");
        assertThat(con.getResponseCode(), is(200));
        assertThat(systemStore.getCredentials(systemStore.getDomainByName("smokes")), is(Collections.<Credentials>emptyList()));

        // delete domain
        con = deleteConfigDotXml(systemStore, "smokes");
        assertThat(con.getResponseCode(), is(200));
        assertThat(systemStore.getDomainByName("smokes"), nullValue());
    }

    @Test
    void restCRUDNonHappy() throws Exception {
        JenkinsRule.WebClient wc = j.createWebClient();
        j.getInstance().setCrumbIssuer(null);
        assertThat(systemStore.getDomainByName("smokes"), nullValue());
        // create domain
        HttpURLConnection con =
                postCreateByXml(systemStore, """
                        <com.cloudbees.plugins.credentials.domains.Domain>
                          <name>smokes</name>
                        </com.cloudbees.plugins.credentials.domains.Domain>""");
        assumeTrue(con.getResponseCode() == 200);
        con = postCreateByXml(systemStore, """
                <com.cloudbees.plugins.credentials.domains.Domain>
                  <name>smokes</name>
                </com.cloudbees.plugins.credentials.domains.Domain>""");
        assertThat(con.getResponseCode(), is(HttpServletResponse.SC_CONFLICT));

        // update domain
        con = postConfigDotXml(systemStore, "no-smokes", """
                <com.cloudbees.plugins.credentials.domains.Domain>
                  <name>no-smokes</name>
                <specifications>
                <com.cloudbees.plugins.credentials.domains.HostnameSpecification>
                <includes>smokes.example.com</includes>
                <excludes/>
                </com.cloudbees.plugins.credentials.domains.HostnameSpecification>
                </specifications>
                </com.cloudbees.plugins.credentials.domains.Domain>""");
        assertThat(con.getResponseCode(), is(404));

        // create credential
        con = postCreateByXml(systemStore, "smokes",
		        """
                        <com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>
                          <scope>GLOBAL</scope>
                          <id>smokey-id</id>
                          <description>created from xml</description>
                          <username>example-com-deployer</username>
                          <password>super-secret</password>
                        </com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>""");
        assumeTrue(con.getResponseCode() == 200);
        con = postCreateByXml(systemStore, "smokes",
		        """
                        <com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>
                          <scope>GLOBAL</scope>
                          <id>smokey-id</id>
                          <description>created from xml</description>
                          <username>example-com-deployer</username>
                          <password>super-secret</password>
                        </com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>""");
        assertThat(con.getResponseCode(), is(HttpServletResponse.SC_CONFLICT));
    }

    @Test
    @Issue("JENKINS-74964")
    void createCredentialsWithInvalidPEMCertificateReturnsJsonError() throws Exception {
        j.getInstance().setCrumbIssuer(null);

        String invalidPem = "this is not a valid PEM certificate or key";

        JSONObject keyStoreSource = new JSONObject()
                .element("stapler-class", CertificateCredentialsImpl.PEMEntryKeyStoreSource.class.getName())
                .element("certChain", invalidPem)
                .element("privateKey", invalidPem);

        JSONObject credentials = new JSONObject()
                .element("stapler-class", CertificateCredentialsImpl.class.getName())
                .element("scope", "GLOBAL")
                .element("id", "test-invalid-cert-" + new Random().nextInt(Integer.MAX_VALUE))
                .element("description", "Invalid certificate test")
                .element("password", "secret")
                .element("keyStoreSource", keyStoreSource);

        JSONObject form = new JSONObject()
                .element("credentials", credentials);

        HttpURLConnection con = (HttpURLConnection) new URL(j.getURL(),
                "credentials/store/system/domain/_/createCredentials").openConnection();
        con.setRequestMethod("POST");
        con.setRequestProperty("Content-Type", "application/x-www-form-urlencoded;charset=utf-8");
        con.setRequestProperty("Accept", "application/json");
        con.setDoOutput(true);
        con.getOutputStream().write(
                ("json=" + URLEncoder.encode(form.toString(), "UTF-8")).getBytes(StandardCharsets.UTF_8));

        assertThat(con.getResponseCode(), is(HttpServletResponse.SC_OK));
        JSONObject response = JSONObject.fromObject(readResponseBody(con));
        assertThat(response.getString("status"), is("ok"));
        JSONObject data = response.getJSONObject("data");
        assertThat(data.getString("notificationType"), is("ERROR"));
        assertThat(data.getString("message"), notNullValue());
    }

    @Test
    @Issue("JENKINS-75943")
    void createCredentialsFromFormRejectsIllegalId() throws Exception {
        j.getInstance().setCrumbIssuer(null);
        HttpURLConnection con = postCreateByForm(systemStore, null,
                "{\"credentials\": {\"$class\": \"com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl\", "
                        + "\"scope\": \"GLOBAL\", \"id\": \"valid.id\", \"description\": \"first\", "
                        + "\"username\": \"bob\", \"password\": \"secret\"}}");
        assertThat(con.getResponseCode(), is(HttpServletResponse.SC_FOUND));
        assertThat(CredentialsMatchers.firstOrNull(systemStore.getCredentials(Domain.global()),
                CredentialsMatchers.withId("valid.id")), notNullValue());

        con = postCreateByForm(systemStore, null,
                "{\"credentials\": {\"$class\": \"com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl\", "
                        + "\"scope\": \"GLOBAL\", \"id\": \"illegal?id\", \"description\": \"second\", "
                        + "\"username\": \"bob\", \"password\": \"secret\"}}");
        assertThat(con.getResponseCode(), is(HttpServletResponse.SC_BAD_REQUEST));
        assertThat(CredentialsMatchers.firstOrNull(systemStore.getCredentials(Domain.global()),
                CredentialsMatchers.withId("illegal?id")), nullValue());

        con = postCreateByForm(systemStore, null,
                "{\"credentials\": {\"$class\": \"com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl\", "
                        + "\"scope\": \"GLOBAL\", \"id\": \"illegal?id\", \"description\": \"third\", "
                        + "\"username\": \"bob\", \"password\": \"secret\"}}", true);
        assertThat(con.getResponseCode(), is(HttpServletResponse.SC_OK));
        JSONObject response = JSONObject.fromObject(readResponseBody(con));
        assertThat(response.getString("status"), is("ok"));
        JSONObject data = response.getJSONObject("data");
        assertThat(data.getString("notificationType"), is("ERROR"));
        assertThat(data.getString("message"), not(emptyString()));
        assertThat(CredentialsMatchers.firstOrNull(systemStore.getCredentials(Domain.global()),
                CredentialsMatchers.withId("illegal?id")), nullValue());
    }

    @Test
    @Issue("JENKINS-75943")
    void createCredentialsFromXmlRejectsIllegalId() throws Exception {
        j.getInstance().setCrumbIssuer(null);
        HttpURLConnection con = postCreateByXml(systemStore, null, usernamePasswordXml("illegal?id", "created"));
        assertThat(con.getResponseCode(), is(HttpServletResponse.SC_BAD_REQUEST));
        assertThat(CredentialsMatchers.firstOrNull(systemStore.getCredentials(Domain.global()),
                CredentialsMatchers.withId("illegal?id")), nullValue());
    }

    @Test
    @Issue("JENKINS-75943")
    void createCredentialsRejectsIdsWithCharactersTheFormWarnsAbout() throws Exception {
        j.getInstance().setCrumbIssuer(null);
        HttpURLConnection con = postCreateByForm(systemStore, null,
                "{\"credentials\": " + usernamePasswordJson("has space", "form") + "}");
        assertThat(con.getResponseCode(), is(HttpServletResponse.SC_BAD_REQUEST));
        con = postCreateByXml(systemStore, null, usernamePasswordXml("has space", "xml"));
        assertThat(con.getResponseCode(), is(HttpServletResponse.SC_BAD_REQUEST));
        assertThat(CredentialsMatchers.firstOrNull(systemStore.getCredentials(Domain.global()),
                CredentialsMatchers.withId("has space")), nullValue());
    }

    @Test
    @Issue("JENKINS-75943")
    void createCredentialsFromXmlWithoutIdIsRejected() throws Exception {
        j.getInstance().setCrumbIssuer(null);
        HttpURLConnection con = postCreateByXml(systemStore, null,
                "<com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>"
                        + "<scope>GLOBAL</scope><username>bob</username><password>secret</password>"
                        + "</com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>");
        assertThat(con.getResponseCode(), is(HttpServletResponse.SC_BAD_REQUEST));
        assertThat(systemStore.getCredentials(Domain.global()).isEmpty(), is(true));
    }

    @Test
    @Issue("JENKINS-75943")
    void updateCredentialsFromXmlOnlyChecksChangedId() throws Exception {
        j.getInstance().setCrumbIssuer(null);
        systemStore.addCredentials(Domain.global(),
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "old?id", "pre saved", "bob", "secret"));

        HttpURLConnection con = postConfigDotXml(systemStore, null, "old?id", usernamePasswordXml("old?id", "updated"));
        assertThat(con.getResponseCode(), is(HttpServletResponse.SC_OK));
        assertThat(CredentialsMatchers.firstOrNull(systemStore.getCredentials(Domain.global()),
                CredentialsMatchers.withId("old?id")), hasProperty("description", is("updated")));

        con = postConfigDotXml(systemStore, null, "old?id", usernamePasswordXml("new?id", "renamed"));
        assertThat(con.getResponseCode(), is(HttpServletResponse.SC_BAD_REQUEST));
        assertThat(CredentialsMatchers.firstOrNull(systemStore.getCredentials(Domain.global()),
                CredentialsMatchers.withId("new?id")), nullValue());
        assertThat(CredentialsMatchers.firstOrNull(systemStore.getCredentials(Domain.global()),
                CredentialsMatchers.withId("old?id")), notNullValue());
    }

    @Test
    @Issue("JENKINS-75943")
    void updateCredentialsFromFormOnlyChecksChangedId() throws Exception {
        j.getInstance().setCrumbIssuer(null);
        systemStore.addCredentials(Domain.global(),
                new UsernamePasswordCredentialsImpl(CredentialsScope.GLOBAL, "old?id", "pre saved", "bob", "secret"));

        HttpURLConnection con = postUpdateByForm(systemStore, "old?id", usernamePasswordJson("old?id", "updated"));
        assertThat(con.getResponseCode(), is(HttpServletResponse.SC_FOUND));
        assertThat(CredentialsMatchers.firstOrNull(systemStore.getCredentials(Domain.global()),
                CredentialsMatchers.withId("old?id")), hasProperty("description", is("updated")));

        con = postUpdateByForm(systemStore, "old?id", usernamePasswordJson("new?id", "renamed"));
        assertThat(con.getResponseCode(), is(HttpServletResponse.SC_BAD_REQUEST));
        assertThat(CredentialsMatchers.firstOrNull(systemStore.getCredentials(Domain.global()),
                CredentialsMatchers.withId("new?id")), nullValue());
        assertThat(CredentialsMatchers.firstOrNull(systemStore.getCredentials(Domain.global()),
                CredentialsMatchers.withId("old?id")), notNullValue());
    }

    private static String usernamePasswordXml(String id, String description) {
        return "<com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>"
                + "<scope>GLOBAL</scope><id>" + id + "</id><description>" + description + "</description>"
                + "<username>bob</username><password>secret</password>"
                + "</com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>";
    }

    private static String usernamePasswordJson(String id, String description) {
        return "{\"$class\": \"com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl\", "
                + "\"scope\": \"GLOBAL\", \"id\": \"" + id + "\", \"description\": \"" + description + "\", "
                + "\"username\": \"bob\", \"password\": \"secret\"}";
    }

    private HttpURLConnection postUpdateByForm(CredentialsStore store, String credentialsId, String json)
            throws IOException {
        HttpURLConnection con = (HttpURLConnection) new URL(j.getURL(),
                "credentials/store/" + store.getStoreAction().getUrlName() + "/domain/_/credential/"
                        + Util.rawEncode(credentialsId) + "/updateSubmit").openConnection();
        con.setRequestMethod("POST");
        con.setInstanceFollowRedirects(false);
        con.setRequestProperty("Content-Type", "application/x-www-form-urlencoded;charset=utf-8");
        con.setDoOutput(true);
        con.getOutputStream()
                .write(("json=" + URLEncoder.encode(json, StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8));
        return con;
    }

    private static String readResponseBody(HttpURLConnection con) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        try (InputStream is = con.getInputStream()) {
            while ((n = is.read(buf)) >= 0) {
                baos.write(buf, 0, n);
            }
        }
        return new String(baos.toByteArray(), StandardCharsets.UTF_8);
    }

    private HttpURLConnection postCreateByForm(CredentialsStore store, String domainName, String json)
            throws IOException {
        return postCreateByForm(store, domainName, json, false);
    }

    private HttpURLConnection postCreateByForm(CredentialsStore store, String domainName, String json,
            boolean acceptJson) throws IOException {
        HttpURLConnection con = (HttpURLConnection) new URL(j.getURL(),
                "credentials/store/" + store.getStoreAction().getUrlName() + "/domain/" + Util
                        .rawEncode(StringUtils.defaultIfBlank(domainName, "_")) + "/createCredentials")
                .openConnection();
        con.setRequestMethod("POST");
        con.setInstanceFollowRedirects(false);
        con.setRequestProperty("Content-Type", "application/x-www-form-urlencoded;charset=utf-8");
        if (acceptJson) {
            con.setRequestProperty("Accept", "application/json");
        }
        con.setDoOutput(true);
        con.getOutputStream()
                .write(("json=" + URLEncoder.encode(json, StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8));
        return con;
    }

    private HttpURLConnection postCreateByXml(CredentialsStore store, String xml)
            throws IOException {
        HttpURLConnection con = (HttpURLConnection) new URL(j.getURL(),
                "credentials/store/" + store.getStoreAction().getUrlName() + "/createDomain").openConnection();
        con.setRequestMethod("POST");
        con.setRequestProperty("Content-Type", "application/xml;charset=utf-8");
        con.setDoOutput(true);
        con.getOutputStream().write(xml.getBytes(StandardCharsets.UTF_8));
        return con;
    }

    private HttpURLConnection postCreateByXml(CredentialsStore store, String domainName, String xml)
            throws IOException {
        HttpURLConnection con = (HttpURLConnection) new URL(j.getURL(),
                "credentials/store/" + store.getStoreAction().getUrlName() + "/domain/" + Util
                        .rawEncode(StringUtils.defaultIfBlank(domainName, "_")) + "/createCredentials")
                .openConnection();

        con.setRequestMethod("POST");
        con.setRequestProperty("Content-Type", "application/xml;charset=utf-8");
        con.setDoOutput(true);
        con.getOutputStream().write(xml.getBytes(StandardCharsets.UTF_8));
        return con;
    }

    private HttpURLConnection postConfigDotXml(CredentialsStore store, String domainName, String xml)
            throws IOException {
        HttpURLConnection con = (HttpURLConnection) new URL(j.getURL(),
                "credentials/store/" + store.getStoreAction().getUrlName() + "/domain/" + Util
                        .rawEncode(StringUtils.defaultIfBlank(domainName, "_")) + "/config.xml").openConnection();
        con.setRequestMethod("POST");
        con.setRequestProperty("Content-Type", "application/xml;charset=utf-8");
        con.setDoOutput(true);
        con.getOutputStream().write(xml.getBytes(StandardCharsets.UTF_8));
        return con;
    }

    private HttpURLConnection postConfigDotXml(CredentialsStore store, String domainName, String credentialsId,
                                               String xml) throws IOException {
        HttpURLConnection con = (HttpURLConnection) new URL(j.getURL(),
                "credentials/store/" + store.getStoreAction().getUrlName() + "/domain/" + Util
                        .rawEncode(StringUtils.defaultIfBlank(domainName, "_")) + "/credential/" + Util
                        .rawEncode(credentialsId) + "/config.xml").openConnection();
        con.setRequestMethod("POST");
        con.setRequestProperty("Content-Type", "application/xml;charset=utf-8");
        con.setDoOutput(true);
        con.getOutputStream().write(xml.getBytes(StandardCharsets.UTF_8));
        return con;
    }

    private HttpURLConnection deleteConfigDotXml(CredentialsStore store, String domainName)
            throws IOException {
        HttpURLConnection con = (HttpURLConnection) new URL(j.getURL(),
                "credentials/store/" + store.getStoreAction().getUrlName() + "/domain/" + Util
                        .rawEncode(StringUtils.defaultIfBlank(domainName, "_")) + "/config.xml").openConnection();
        con.setRequestMethod("DELETE");
        return con;
    }

    private HttpURLConnection deleteConfigDotXml(CredentialsStore store, String domainName, String credentialsId)
            throws IOException {
        HttpURLConnection con = (HttpURLConnection) new URL(j.getURL(),
                "credentials/store/" + store.getStoreAction().getUrlName() + "/domain/" + Util
                        .rawEncode(StringUtils.defaultIfBlank(domainName, "_")) + "/credential/" + Util
                        .rawEncode(credentialsId) + "/config.xml").openConnection();
        con.setRequestMethod("DELETE");
        return con;
    }

}
