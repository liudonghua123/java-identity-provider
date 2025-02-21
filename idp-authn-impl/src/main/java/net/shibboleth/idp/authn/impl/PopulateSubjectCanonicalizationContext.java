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

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;

import org.opensaml.profile.context.ProfileRequestContext;
import org.slf4j.Logger;

import net.shibboleth.idp.authn.AbstractSubjectCanonicalizationAction;
import net.shibboleth.idp.authn.SubjectCanonicalizationFlowDescriptor;
import net.shibboleth.idp.authn.context.SubjectCanonicalizationContext;
import net.shibboleth.shared.collection.CollectionSupport;
import net.shibboleth.shared.logic.Constraint;
import net.shibboleth.shared.primitive.LoggerFactory;
import net.shibboleth.shared.primitive.StringSupport;
import net.shibboleth.shared.spring.config.IdentifiedComponentManager;

/**
 * An action that populates a {@link SubjectCanonicalizationContext} with the
 * {@link SubjectCanonicalizationFlowDescriptor} objects configured into the IdP,
 * optionally along with the actual descriptor IDs to try in a particular order.
 * 
 * <p>The latter set filters the former and controls the order of insertion
 * into the context.</p>
 * 
 * @event {@link org.opensaml.profile.action.EventIds#PROCEED_EVENT_ID}
 * @pre <pre>ProfileRequestContext.getSubcontext(SubjectCanonicalizationContext.class) != null</pre>
 * @post The SubjectCanonicalizationContext is modified as above.
 */
public class PopulateSubjectCanonicalizationContext extends AbstractSubjectCanonicalizationAction {

    /** Class logger. */
    @Nonnull private final Logger log = LoggerFactory.getLogger(PopulateSubjectCanonicalizationContext.class);
    
    /** The flows to make available for possible use. */
    @Nonnull private Map<String,SubjectCanonicalizationFlowDescriptor> availableFlows;
    
    /** This is the actual set of descriptor component IDs to install for use in their designated order. */
    @Nonnull private Collection<String> usableFlows;

    /** Constructor. */
    PopulateSubjectCanonicalizationContext() {
        availableFlows = new LinkedHashMap<>();
        usableFlows = CollectionSupport.emptyList();
    }
    
    /**
     * Set the flows available for possible use.
     * 
     * @param flows the flows available for possible use
     */
    public void setAvailableFlows(@Nonnull final Collection<SubjectCanonicalizationFlowDescriptor> flows) {
        checkSetterPreconditions();

        Constraint.isNotNull(flows, "Flow collection cannot be null").forEach(fd -> {
            availableFlows.put(fd.ensureId(), fd);
        });
    }

    /**
     * Set the flows available for possible use via a manager object.
     * 
     * <p>Use of this variant setter should be accompanied by use of the {@link #setUsableFlows(List)} method
     * introduced to filter the eventual list.</p> 
     * 
     * @param manager the flows available for possible use
     * 
     * @since 5.2.0
     */
    public void setAvailableFlows(
            @Nonnull final IdentifiedComponentManager<SubjectCanonicalizationFlowDescriptor> manager) {
        checkSetterPreconditions();
        
        manager.getComponents().forEach(fd -> {
            availableFlows.put(fd.ensureId(), fd);
        });
    }

    /**
     * Set an optional ordered list of flow descriptor IDs that should filter the available flows and
     * provide an alternative order of use from the injected collection's implied order.
     * 
     * @param usable {@link SubjectCanonicalizationFlowDescriptor} IDs, in ordered list of use
     * 
     * @since 5.2.0
     */
    public void setUsableFlows(@Nullable final List<String> usable) {
        checkSetterPreconditions();
        // This method does guarantee order based on the source.
        usableFlows = StringSupport.normalizeStringCollection(usable);
    }
    
    /** {@inheritDoc} */
    @Override
    protected void doExecute(@Nonnull final ProfileRequestContext profileRequestContext,
            @Nonnull final SubjectCanonicalizationContext c14nContext) {

        if (usableFlows.isEmpty()) {
            log.debug("{} Installing {} c14n flows into SubjectCanonicalizationContext", getLogPrefix(),
                    availableFlows.size());
            // It is presumed (and we need for this) to maintain order.
            c14nContext.getPotentialFlows().putAll(availableFlows);
        } else {
            for (final String id : usableFlows) {
                final var fd = availableFlows.get(id);
                if (fd != null) {
                    c14nContext.getPotentialFlows().put(id, fd);
                } else {
                    log.warn("{} Skipping installation of flow descriptor '{}', not available in configuration?",
                            getLogPrefix(), id);
                }
            }
            log.debug("{} Installed {} c14n flows into SubjectCanonicalizationContext", getLogPrefix(),
                    c14nContext.getPotentialFlows().size());
        }
    }
    
}