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

import java.util.Collection;
import java.util.function.Function;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;

import org.opensaml.profile.context.ProfileRequestContext;
import org.opensaml.profile.logic.NoIntegrityMessageChannelPredicate;

import net.shibboleth.idp.attribute.IdPAttribute;
import net.shibboleth.saml.profile.config.SAMLAssertionProducingProfileConfiguration;
import net.shibboleth.shared.annotation.constraint.NotEmpty;
import net.shibboleth.shared.annotation.constraint.NotLive;
import net.shibboleth.shared.annotation.constraint.Unmodifiable;
import net.shibboleth.shared.collection.CollectionSupport;
import net.shibboleth.shared.logic.Constraint;
import net.shibboleth.shared.logic.FunctionSupport;
import net.shibboleth.shared.primitive.StringSupport;

/** Configuration support for SAML 1 attribute query requests. */
public class AttributeQueryProfileConfiguration extends AbstractSAML1AssertionProducingProfileConfiguration
        implements net.shibboleth.saml.saml1.profile.config.AttributeQueryProfileConfiguration,
            SAMLAssertionProducingProfileConfiguration {
    
    /** Name of profile counter. */
    @Nonnull @NotEmpty public static final String PROFILE_COUNTER = "net.shibboleth.idp.profiles.saml1.query.attribute";

    /** Lookup strategy for requested IdP attribute names to pass into resolver. */
    @Nonnull private Function<ProfileRequestContext,Collection<String>> requestedIdPAttributeNamesLookupStrategy;
    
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
        requestedIdPAttributeNamesLookupStrategy = FunctionSupport.constant(null);
        attributeRecipientGroupIDLookupStrategy = FunctionSupport.constant(null);
    }

    /** {@inheritDoc} */
    public boolean isResolveAttributes(@Nullable final ProfileRequestContext profileRequestContext) {
        return true;
    }

    /** {@inheritDoc} */
    @Nonnull @Unmodifiable @NotLive public Collection<String> getRequestedIdPAttributeNames(
            @Nullable final ProfileRequestContext profileRequestContext) {
        final Collection<String> names = requestedIdPAttributeNamesLookupStrategy.apply(profileRequestContext);
        if (names != null) {
            return CollectionSupport.copyToSet(names);
        }
        return CollectionSupport.emptySet();
    }
    
    /**
     * Set {@link IdPAttribute} names to resolve (if resolving attributes). 
     * 
     * @param names {@link IdPAttribute} names to resolve
     * 
     * @since 5.2.0
     */
    public void setRequestedIdPAttributeNames(@Nullable final Collection<String> names) {
        if (names == null || names.isEmpty()) {
            requestedIdPAttributeNamesLookupStrategy = FunctionSupport.constant(null);
        } else {
            requestedIdPAttributeNamesLookupStrategy = FunctionSupport.constant(
                    CollectionSupport.copyToSet(StringSupport.normalizeStringCollection(names)));
        }
    }
    
    /**
     * Lookup strategy for {@link IdPAttribute} names to resolve (if resolving attributes).
     * 
     * @param strategy lookup strategy
     * 
     * @since 5.2.0
     */
    public void setRequestedIdPAttributeNamesLookupStrategy(
            @Nonnull final Function<ProfileRequestContext,Collection<String>> strategy) {
        requestedIdPAttributeNamesLookupStrategy =
                Constraint.isNotNull(strategy, "Requested IdPAttribute names lookup strategy cannot be null");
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