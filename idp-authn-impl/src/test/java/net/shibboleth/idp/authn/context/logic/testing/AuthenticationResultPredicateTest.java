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

package net.shibboleth.idp.authn.context.logic.testing;

import java.util.HashMap;
import java.util.Map;

import javax.security.auth.Subject;

import org.opensaml.profile.context.ProfileRequestContext;
import org.testng.Assert;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import net.shibboleth.idp.authn.AuthenticationResult;
import net.shibboleth.idp.authn.context.AuthenticationContext;
import net.shibboleth.idp.authn.context.SubjectContext;
import net.shibboleth.idp.authn.context.logic.AuthenticationResultPredicate;
import net.shibboleth.idp.authn.principal.AuthenticationResultPrincipal;
import net.shibboleth.idp.profile.testing.RequestContextBuilder;
import net.shibboleth.shared.collection.CollectionSupport;
import net.shibboleth.shared.component.ComponentInitializationException;

/**
 * Unit test for {@link AuthenticationResultPredicate}.
 */
@SuppressWarnings("javadoc")
public class AuthenticationResultPredicateTest {

    protected ProfileRequestContext prc;
    protected Map<String,AuthenticationResult> results;
    
    @BeforeClass
    public void initResults() {
        results = new HashMap<>();
        
        results.put("authn/Foo", new AuthenticationResult("authn/Foo", new Subject()));
        
        final AuthenticationResult nested = new AuthenticationResult("authn/Nested", new Subject());
        
        final Subject subject = new Subject();
        subject.getPrincipals().add(new AuthenticationResultPrincipal(nested));
        results.put("authn/MFA", new AuthenticationResult("authn/MFA", subject));
    }
    
    @BeforeMethod
    public void setUp() throws ComponentInitializationException {
        prc = new RequestContextBuilder().buildProfileRequestContext();
    }
    
    @Test
    public void testResultFinal() {
        final AuthenticationResultPredicate condition = new AuthenticationResultPredicate();
        condition.setIncludeIntermediateResults(false);
        condition.setIncludedFlows(CollectionSupport.listOf("Nested", "Absent"));
        
        // Test without adding to tree, so no match.
        Assert.assertFalse(condition.test(prc));
        
        // Add to tree and test again.
        prc.ensureSubcontext(SubjectContext.class).getAuthenticationResults().putAll(results);
        Assert.assertTrue(condition.test(prc));
    }
    
    @Test
    public void testResultIntermediate() {
        final AuthenticationResultPredicate condition = new AuthenticationResultPredicate();
        condition.setIncludeIntermediateResults(true);
        condition.setIncludedFlows(CollectionSupport.listOf("Nested", "Absent"));
        
        // Test without adding to tree, so no match.
        Assert.assertFalse(condition.test(prc));
        
        // Add to tree and test again.
        prc.ensureSubcontext(AuthenticationContext.class).getActiveResults().putAll(results);
        Assert.assertTrue(condition.test(prc));
    }
    
}