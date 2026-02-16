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

package net.shibboleth.idp.test.flows;

import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Unit test for regressions in fix for IDP-2434.
 * 
 * <p>Ensures legacy login flow descriptors are overriding system beans, but it notably
 * cannot absolutely prevent a false positive because if the beans were to collide with
 * the same ID, it is non-deterministic which one will be "seen" by the IdP.</p> 
 */
public class AuthnFlowOverrideTest extends AbstractFlowTest {

    /**
     * Interrogates flow descriptors to ensure overrides occurred.
     */
    @Test
    public void testFlowDescriptors() {
        final var descriptors = authnFlowManager.getComponents();
        
        var fd = descriptors.stream().filter(c -> { return "authn/SPNEGO".equals(c.getId()); }).findFirst();
        Assert.assertTrue(fd.isPresent());
        Assert.assertEquals(fd.get().getOrder(), 42);
        Assert.assertEquals(fd.get().getFlowId(), "authn/SPNEGO-Test");

        fd = descriptors.stream().filter(c -> { return "authn/X509".equals(c.getId()); }).findFirst();
        Assert.assertTrue(fd.isPresent());
        Assert.assertEquals(fd.get().getOrder(), 43);
        Assert.assertEquals(fd.get().getFlowId(), "authn/X509-Test");

        fd = descriptors.stream().filter(c -> { return "authn/External".equals(c.getId()); }).findFirst();
        Assert.assertTrue(fd.isPresent());
        Assert.assertEquals(fd.get().getOrder(), 1000);
        Assert.assertEquals(fd.get().getFlowId(), "authn/External");
    }
    
}