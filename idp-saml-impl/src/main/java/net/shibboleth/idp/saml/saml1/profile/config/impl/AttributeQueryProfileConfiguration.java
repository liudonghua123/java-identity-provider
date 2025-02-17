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

package net.shibboleth.idp.saml.saml1.profile.config.impl;

import java.util.function.Function;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;

import org.opensaml.profile.context.ProfileRequestContext;
import org.opensaml.profile.logic.NoIntegrityMessageChannelPredicate;

import net.shibboleth.saml.profile.config.SAMLAssertionProducingProfileConfiguration;
import net.shibboleth.shared.annotation.constraint.NotEmpty;
import net.shibboleth.shared.logic.Constraint;
import net.shibboleth.shared.logic.FunctionSupport;

/** Configuration support for SAML 1 attribute query requests. */
public class AttributeQueryProfileConfiguration extends AbstractSAML1AssertionProducingProfileConfiguration
        implements net.shibboleth.saml.saml1.profile.config.AttributeQueryProfileConfiguration,
            SAMLAssertionProducingProfileConfiguration {
    
    /** Name of profile counter. */
    @Nonnull @NotEmpty public static final String PROFILE_COUNTER = "net.shibboleth.idp.profiles.saml1.query.attribute";
    
    /** Lookup strategy for attribute recipient group ID. */
    @Nonnull private Function<ProfileRequestContext,String> attributeRecipientGroupIDLookupStrategy;
    
    /** Constructor. */
    public AttributeQueryProfileConfiguration() {
        this(PROFILE_ID);
    }

    /**
     * Constructor.
     * 
     * @param profileId unique ID for this profile
     */
    protected AttributeQueryProfileConfiguration(@Nonnull @NotEmpty final String profileId) {
        super(profileId);
        setSignResponsesPredicate(new NoIntegrityMessageChannelPredicate());
        attributeRecipientGroupIDLookupStrategy = FunctionSupport.constant(null);
    }

    /** {@inheritDoc} */
    public boolean isResolveAttributes(@Nullable final ProfileRequestContext profileRequestContext) {
        return true;
    }

    /** {@inheritDoc} */
    @Nullable public String getAttributeRecipientGroupID(@Nullable final ProfileRequestContext profileRequestContext) {
        return attributeRecipientGroupIDLookupStrategy.apply(profileRequestContext);
    }
    
    /**
     * Set the group of services for which attributes are being resolved.
     * 
     * @param groupID group identifier
     * 
     * @since 5.2.0
     */
    public void setAttributeRecipientGroupID(@Nullable final String groupID) {
        attributeRecipientGroupIDLookupStrategy = FunctionSupport.constant(groupID);
    }

    /**
     * Set the lookup strategy for the group of services for which attributes are being resolved.
     * 
     * @param strategy  lookup strategy
     * 
     * @since 5.2.0
     */
    public void setAttributeRecipientGroupIDLookupStrategy(
            @Nonnull final Function<ProfileRequestContext,String> strategy) {
        attributeRecipientGroupIDLookupStrategy =
                Constraint.isNotNull(strategy, "Group ID lookup strategy cannot be null");
    }

}