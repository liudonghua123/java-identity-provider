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

package net.shibboleth.idp.authn.impl;

import java.util.Arrays;

import javax.security.auth.Subject;

import net.shibboleth.idp.authn.AuthnEventIds;
import net.shibboleth.idp.authn.context.SubjectCanonicalizationContext;
import net.shibboleth.idp.authn.impl.testing.BaseAuthenticationContextTest;
import net.shibboleth.idp.authn.principal.UsernamePrincipal;
import net.shibboleth.shared.collection.Pair;
import net.shibboleth.shared.component.ComponentInitializationException;

import org.opensaml.profile.action.EventIds;
import org.testng.Assert;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

/** {@link SimpleSubjectCanonicalization} unit test. */
@SuppressWarnings("javadoc")
public class SimpleSubjectCanonicalizationTest extends BaseAuthenticationContextTest {
    
    private SimpleSubjectCanonicalization action; 
    
    @BeforeMethod public void setUp() throws ComponentInitializationException {
        super.setUp();
        
        action = new SimpleSubjectCanonicalization();
        action.setId("c14n/simple");
        action.setTransforms(Arrays.asList(new Pair<>("^(.+)@osu\\.edu$", "$1")));
        action.initialize();
    }
    
    @Test public void testNoContext() {
        final String event = action.apply(null);
        Assert.assertEquals(event, AuthnEventIds.INVALID_SUBJECT_C14N_CTX);
    }

    @Test public void testNoPrincipal() {
        final Subject subject = new Subject();
        final var c14n = prc.ensureSubcontext(SubjectCanonicalizationContext.class).setSubject(subject);
        
        final String event = action.apply(c14n);
        
        Assert.assertEquals(event, AuthnEventIds.INVALID_SUBJECT);
        final SubjectCanonicalizationContext scc = prc.getSubcontext(SubjectCanonicalizationContext.class);
        assert scc != null;
        Assert.assertNotNull(scc.getException());
    }

    @Test public void testMultiPrincipals() {
        final Subject subject = new Subject();
        subject.getPrincipals().add(new UsernamePrincipal("foo"));
        subject.getPrincipals().add(new UsernamePrincipal("bar"));
        final var c14n = prc.ensureSubcontext(SubjectCanonicalizationContext.class).setSubject(subject);
        
        final String event = action.apply(c14n);
        
        Assert.assertEquals(event, AuthnEventIds.INVALID_SUBJECT);
        final SubjectCanonicalizationContext scc = prc.getSubcontext(SubjectCanonicalizationContext.class);
        assert scc != null;
        Assert.assertNotNull(scc.getException());
    }

    @Test public void testSuccess() {
        Subject subject = new Subject();
        subject.getPrincipals().add(new UsernamePrincipal("foo"));
        final var c14n = prc.ensureSubcontext(SubjectCanonicalizationContext.class).setSubject(subject);
        
        final String event = action.apply(c14n);
        
        Assert.assertEquals(event, EventIds.PROCEED_EVENT_ID);
        SubjectCanonicalizationContext sc = prc.getSubcontext(SubjectCanonicalizationContext.class);
        assert sc != null;
        Assert.assertEquals(sc.getPrincipalName(), "foo");
    }

    @Test public void testTransform() {
        Subject subject = new Subject();
        subject.getPrincipals().add(new UsernamePrincipal("foo@osu.edu"));
        final var c14n = prc.ensureSubcontext(SubjectCanonicalizationContext.class).setSubject(subject);
        
        final String event = action.apply(c14n);
        
        Assert.assertEquals(event, EventIds.PROCEED_EVENT_ID);
        SubjectCanonicalizationContext sc = prc.getSubcontext(SubjectCanonicalizationContext.class);
        assert sc != null;
        Assert.assertEquals(sc.getPrincipalName(), "foo");
    }
    
}