/*
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package net.shibboleth.idp.authn.principal.impl;

import java.io.IOException;
import java.time.ZoneId;
import java.time.ZonedDateTime;

import javax.security.auth.x500.X500Principal;

import org.ldaptive.LdapAttribute;
import org.ldaptive.LdapEntry;
import org.ldaptive.auth.ext.PasswordPolicyAccountState;
import org.ldaptive.control.PasswordPolicyControl;
import org.ldaptive.jaas.LdapPrincipal;
import org.testng.Assert;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

/** Unit test for {@link LDAPPrincipalSerializer}. */
@SuppressWarnings("javadoc")
public class LDAPPrincipalSerializerTest {

    LDAPPrincipalSerializer serializer;

    @BeforeClass
    public void setUp() {
        serializer = new LDAPPrincipalSerializer();
    }

    @Test
    public void testRoundTrip() throws IOException {
        final LdapPrincipal p1 = new LdapPrincipal("alice", null);
        final String s = serializer.serialize(p1);
        Assert.assertEquals(s, "{\"LDAPN\":\"alice\"}");
        Assert.assertTrue(serializer.supports(s));
        final LdapPrincipal p2 = serializer.deserialize(s);
        Assert.assertEquals(p1, p2);
        assert p2 != null;
        Assert.assertEquals(p2.getName(), "alice");
        Assert.assertNull(p2.getLdapEntry());
        Assert.assertNull(p2.getAccountState());
    }

    @Test
    public void testRoundTripWithEntry() throws IOException {
        final LdapEntry entry = new LdapEntry();
        entry.setDn("uid=alice");
        entry.addAttributes(new LdapAttribute("uid", "alice"), new LdapAttribute("givenName", "alice"));
        final LdapPrincipal p1 = new LdapPrincipal("alice", entry);
        final String s = serializer.serialize(p1);
        Assert.assertEquals(
            s,
            "{\"LDAPN\":\"alice\",\"LDAPE\":{\"dn\":\"uid=alice\",\"uid\":[\"alice\"],\"givenName\":[\"alice\"]}}");
        Assert.assertTrue(serializer.supports(s));
        final LdapPrincipal p2 = serializer.deserialize(s);
        Assert.assertEquals(p1, p2);
        assert p2 != null;
        Assert.assertEquals(p2.getName(), "alice");
        Assert.assertEquals(p2.getLdapEntry(), entry);
        Assert.assertNull(p2.getAccountState());
    }

    @Test
    public void testSerializeWithEntryAndAccountStateError() throws IOException {
        final LdapEntry entry = new LdapEntry();
        entry.setDn("uid=alice");
        entry.addAttributes(new LdapAttribute("uid", "alice"), new LdapAttribute("givenName", "alice"));
        final PasswordPolicyAccountState accountState = new PasswordPolicyAccountState(
            PasswordPolicyControl.Error.PASSWORD_EXPIRED);
        final LdapPrincipal p1 = new LdapPrincipal("alice", entry, accountState);
        final String s = serializer.serialize(p1);
        Assert.assertEquals(
            s,
            "{" +
                "\"LDAPN\":\"alice\"," +
                "\"LDAPE\":{\"dn\":\"uid=alice\",\"uid\":[\"alice\"],\"givenName\":[\"alice\"]}," +
                "\"LDAPAS\":" +
                    "{" +
                        "\"errors\":[{\"code\":0,\"msg\":\"PASSWORD_EXPIRED\"}]" +
                    "}" +
            "}");
        Assert.assertTrue(serializer.supports(s));
        final LdapPrincipal p2 = serializer.deserialize(s);
        Assert.assertEquals(p1, p2);
        assert p2 != null;
        Assert.assertEquals(p2.getName(), "alice");
        Assert.assertEquals(p2.getLdapEntry(), entry);
        Assert.assertNotNull(p2.getAccountState());
        Assert.assertNull(p2.getAccountState().getWarning());
        Assert.assertEquals(p2.getAccountState().getError().getCode(), 0);
        Assert.assertEquals(p2.getAccountState().getError().getMessage(), "PASSWORD_EXPIRED");
    }

    @Test
    public void testSerializeWithEntryAndAccountStateWarning() throws IOException {
        final LdapEntry entry = new LdapEntry();
        entry.setDn("uid=alice");
        entry.addAttributes(new LdapAttribute("uid", "alice"), new LdapAttribute("givenName", "alice"));
        final ZonedDateTime exp = ZonedDateTime.of(2025, 5, 25, 12, 35, 0, 0, ZoneId.of("UTC"));
        final PasswordPolicyAccountState accountState = new PasswordPolicyAccountState(exp);
        final LdapPrincipal p1 = new LdapPrincipal("alice", entry, accountState);
        final String s = serializer.serialize(p1);
        Assert.assertEquals(
            s,
            "{" +
                "\"LDAPN\":\"alice\"," +
                "\"LDAPE\":{\"dn\":\"uid=alice\",\"uid\":[\"alice\"],\"givenName\":[\"alice\"]}," +
                "\"LDAPAS\":" +
                    "{" +
                        "\"warnings\":[{\"exp\":\"2025-05-25T12:35:00Z[UTC]\",\"loginsRemaining\":-1}]" +
                    "}" +
            "}");
        Assert.assertTrue(serializer.supports(s));
        final LdapPrincipal p2 = serializer.deserialize(s);
        Assert.assertEquals(p1, p2);
        assert p2 != null;
        Assert.assertEquals(p2.getName(), "alice");
        Assert.assertEquals(p2.getLdapEntry(), entry);
        Assert.assertNotNull(p2.getAccountState());
        Assert.assertNull(p2.getAccountState().getError());
        Assert.assertEquals(p2.getAccountState().getWarning().getExpiration(), exp);
        Assert.assertEquals(p2.getAccountState().getWarning().getLoginsRemaining(), -1);
    }

    @Test
    public void testSerializeWithEntryAndAccountStateAll() throws IOException {
        final LdapEntry entry = new LdapEntry();
        entry.setDn("uid=alice");
        entry.addAttributes(new LdapAttribute("uid", "alice"), new LdapAttribute("givenName", "alice"));
        final ZonedDateTime exp = ZonedDateTime.of(2025, 5, 25, 12, 35, 0, 0, ZoneId.of("UTC"));
        final PasswordPolicyAccountState accountState = new PasswordPolicyAccountState(
            exp,
            PasswordPolicyControl.Error.PASSWORD_EXPIRED);
        final LdapPrincipal p1 = new LdapPrincipal("alice", entry, accountState);
        final String s = serializer.serialize(p1);
        Assert.assertEquals(
            s,
            "{" +
                "\"LDAPN\":\"alice\"," +
                "\"LDAPE\":{\"dn\":\"uid=alice\",\"uid\":[\"alice\"],\"givenName\":[\"alice\"]}," +
                "\"LDAPAS\":" +
                    "{" +
                        "\"warnings\":[{\"exp\":\"2025-05-25T12:35:00Z[UTC]\",\"loginsRemaining\":-1}]," +
                        "\"errors\":[{\"code\":0,\"msg\":\"PASSWORD_EXPIRED\"}]" +
                    "}" +
            "}");
        Assert.assertTrue(serializer.supports(s));
        final LdapPrincipal p2 = serializer.deserialize(s);
        Assert.assertEquals(p1, p2);
        assert p2 != null;
        Assert.assertEquals(p2.getName(), "alice");
        Assert.assertEquals(p2.getLdapEntry(), entry);
        Assert.assertNotNull(p2.getAccountState());
        Assert.assertEquals(p2.getAccountState().getWarning().getExpiration(), exp);
        Assert.assertEquals(p2.getAccountState().getWarning().getLoginsRemaining(), -1);
        Assert.assertEquals(p2.getAccountState().getError().getCode(), 0);
        Assert.assertEquals(p2.getAccountState().getError().getMessage(), "PASSWORD_EXPIRED");
    }
}