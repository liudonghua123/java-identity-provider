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

import java.util.ArrayList;
import java.util.Collection;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import javax.security.auth.Subject;

import org.opensaml.profile.action.EventIds;
import org.testng.Assert;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import net.shibboleth.idp.attribute.IdPAttribute;
import net.shibboleth.idp.attribute.ScopedStringAttributeValue;
import net.shibboleth.idp.attribute.StringAttributeValue;
import net.shibboleth.idp.attribute.context.AttributeContext;
import net.shibboleth.idp.attribute.resolver.AttributeResolver;
import net.shibboleth.idp.attribute.resolver.ResolutionException;
import net.shibboleth.idp.attribute.resolver.context.AttributeResolutionContext;
import net.shibboleth.idp.authn.AuthnEventIds;
import net.shibboleth.idp.authn.SubjectCanonicalizationFlowDescriptor;
import net.shibboleth.idp.authn.context.SubjectCanonicalizationContext;
import net.shibboleth.idp.authn.impl.testing.BaseAuthenticationContextTest;
import net.shibboleth.idp.authn.principal.IdPAttributePrincipal;
import net.shibboleth.shared.collection.CollectionSupport;
import net.shibboleth.shared.component.ComponentInitializationException;
import net.shibboleth.shared.testing.MockReloadableService;

/** {@link AttributeSourcedSubjectCanonicalization} unit test. */
@SuppressWarnings("javadoc")
public class AttributeSourcedSubjectCanonicalizationTest extends BaseAuthenticationContextTest {
    
    private SubjectCanonicalizationFlowDescriptor flow;
    private AttributeSourcedSubjectCanonicalization action; 
    private Collection<IdPAttribute> mockData;

    
    @BeforeMethod
    public void setUp() throws ComponentInitializationException {
        super.setUp();
        
        flow = new SubjectCanonicalizationFlowDescriptor();
        flow.setId("c14n/test");
        flow.initialize();
        
        mockData = new ArrayList<>();
        
        action = new AttributeSourcedSubjectCanonicalization();
        action.setId("test");
        action.setAttributeSourceIds(CollectionSupport.listOf("attr1", "attr2"));
        final MockReloadableService<AttributeResolver> mockResolver =
                new MockReloadableService<AttributeResolver>(new MockAttributeResolver());
        action.setAttributeResolver(mockResolver);
        
        prc.ensureSubcontext(SubjectCanonicalizationContext.class).setAttemptedFlow(flow);
    }
    
    @Test(expectedExceptions=ComponentInitializationException.class)
    public void testNoSources() throws ComponentInitializationException {
        action = new AttributeSourcedSubjectCanonicalization();
        action.setId("test");
        action.initialize();
    }
    
    @Test public void testNoContext() throws ComponentInitializationException {
        action.initialize();
        
        prc.removeSubcontext(SubjectCanonicalizationContext.class);
        
        final String event = action.apply(null);
        
        Assert.assertEquals(event, AuthnEventIds.INVALID_SUBJECT_C14N_CTX);
    }

    @Test public void testNoAttributes() throws ComponentInitializationException {
        action.initialize();

        final Subject subject = new Subject();
        final var scc = prc.ensureSubcontext(SubjectCanonicalizationContext.class).setSubject(subject);
        
        final String event = action.apply(scc);
        
        Assert.assertEquals(event, AuthnEventIds.INVALID_SUBJECT);
        Assert.assertNull(scc.getPrincipalName());
    }

    @Test public void testNoSubjectSourcedAttributes() throws ComponentInitializationException {
        action.setResolveFromSubject(true);
        action.initialize();
        
        Subject subject = new Subject();
        final var scc = prc.ensureSubcontext(SubjectCanonicalizationContext.class).setSubject(subject);
        
        final String event = action.apply(scc);
        
        Assert.assertEquals(event, AuthnEventIds.INVALID_SUBJECT);
        Assert.assertNull(scc.getPrincipalName());
    }

    @Test public void testSuccess() throws ComponentInitializationException {
        action.initialize();
        
        final IdPAttribute inputAttribute = new IdPAttribute("attr2");
        inputAttribute.setValues(CollectionSupport.singletonList(new StringAttributeValue("foo")));
        
        final SubjectCanonicalizationContext scc = prc.ensureSubcontext(SubjectCanonicalizationContext.class);
        scc.setSubject(new Subject());
        
        mockData.add(inputAttribute);
        
        final String event = action.apply(scc);
        
        Assert.assertEquals(event, EventIds.PROCEED_EVENT_ID);
        Assert.assertEquals(scc.getPrincipalName(), "foo");
    }

    @Test public void testSubjectSourcedSuccess() throws ComponentInitializationException {
        action.setResolveFromSubject(true);
        action.initialize();
        
        final IdPAttribute inputAttribute = new IdPAttribute("attr2");
        inputAttribute.setValues(CollectionSupport.singletonList(new StringAttributeValue("foo")));
        final Subject subject = new Subject();
        subject.getPrincipals().add(new IdPAttributePrincipal(inputAttribute));
        final SubjectCanonicalizationContext scc = prc.ensureSubcontext(SubjectCanonicalizationContext.class);
        scc.setSubject(subject);

        final String event = action.apply(scc);
        
        Assert.assertEquals(event, EventIds.PROCEED_EVENT_ID);
        Assert.assertEquals(scc.getPrincipalName(), "foo");
    }

    @Test public void testSubjectSourcedScopedSuccess() throws ComponentInitializationException {
        action.setResolveFromSubject(true);
        action.initialize();
        
        final IdPAttribute inputAttribute = new IdPAttribute("attr2");
        inputAttribute.setValues(CollectionSupport.singletonList(new ScopedStringAttributeValue("foo", "scope")));
        final Subject subject = new Subject();
        subject.getPrincipals().add(new IdPAttributePrincipal(inputAttribute));
        final SubjectCanonicalizationContext scc = prc.ensureSubcontext(SubjectCanonicalizationContext.class);
        scc.setSubject(subject);

        final String event = action.apply(scc);
        
        Assert.assertEquals(event, EventIds.PROCEED_EVENT_ID);
        Assert.assertEquals(scc.getPrincipalName(), "foo@scope");
    }
    
    @Test public void testDualSubjectSourcedSuccess() throws ComponentInitializationException {
        action.setResolveFromSubject(true);
        action.initialize();

        final IdPAttribute attr2 = new IdPAttribute("attr2");
        attr2.setValues(CollectionSupport.singletonList(new StringAttributeValue("foo")));

        final IdPAttribute attr2bar = new IdPAttribute("attr2");
        attr2bar.setValues(CollectionSupport.singletonList(new StringAttributeValue("bar")));

        final Subject subject = new Subject();
        subject.getPrincipals().add(new IdPAttributePrincipal(attr2));
        final SubjectCanonicalizationContext scc = prc.ensureSubcontext(SubjectCanonicalizationContext.class);
        scc.setSubject(subject);
        
        mockData.add(attr2bar);
        
        String event = action.apply(scc);
        
        Assert.assertEquals(event, EventIds.PROCEED_EVENT_ID);
        Assert.assertEquals(scc.getPrincipalName(), "foo");

        subject.getPrincipals().clear();
        subject.getPrincipals().add(new IdPAttributePrincipal(attr2bar));
        scc.ensureSubcontext(AttributeContext.class).setIdPAttributes(CollectionSupport.singletonMap(attr2.getId(), attr2));

        event = action.apply(scc);
        
        Assert.assertEquals(event, EventIds.PROCEED_EVENT_ID);
        Assert.assertEquals(scc.getPrincipalName(), "bar");
    }

    @Test public void testDualSubjectSourcedSuccess2() throws ComponentInitializationException {
        action.setResolveFromSubject(true);
        action.initialize();

        final IdPAttribute attr2 = new IdPAttribute("attr2");
        attr2.setValues(CollectionSupport.singletonList(new StringAttributeValue("bar")));

        final IdPAttribute attr1 = new IdPAttribute("attr1");
        attr1.setValues(CollectionSupport.singletonList(new StringAttributeValue("foo")));

        final Subject subject = new Subject();
        subject.getPrincipals().add(new IdPAttributePrincipal(attr2));
        final SubjectCanonicalizationContext scc = prc.ensureSubcontext(SubjectCanonicalizationContext.class);
        scc.setSubject(subject);
        
        mockData.add(attr1);
        
        final String event = action.apply(scc);
        
        Assert.assertEquals(event, EventIds.PROCEED_EVENT_ID);
        Assert.assertEquals(scc.getPrincipalName(), "foo");
    }
    
    public class MockAttributeResolver implements AttributeResolver {
                
        /** {@inheritDoc} */
        @Nullable public String getId() {
            return "mockResolver";
        }

        /** {@inheritDoc} */
        public void resolveAttributes(@Nonnull final AttributeResolutionContext resolutionContext)
                throws ResolutionException {
            
            Assert.assertEquals(resolutionContext.getResolutionLabel(), "c14n/test");
            
            resolutionContext.setResolvedIdPAttributes(mockData);
        }
    }
    
}