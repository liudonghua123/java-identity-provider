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

import javax.annotation.Nonnull;
import javax.annotation.Nullable;

import net.shibboleth.idp.authn.AbstractSubjectCanonicalizationAction;
import net.shibboleth.idp.authn.AuthnEventIds;
import net.shibboleth.idp.authn.SubjectCanonicalizationFlowDescriptor;
import net.shibboleth.idp.authn.SubjectCanonicalizer;
import net.shibboleth.idp.authn.context.SubjectCanonicalizationContext;

import org.opensaml.profile.action.ActionSupport;
import org.opensaml.profile.action.EventIds;
import org.opensaml.profile.context.ProfileRequestContext;
import org.slf4j.Logger;
import net.shibboleth.shared.primitive.LoggerFactory;


/**
 * A canonicalization action that selects a canonicalization flow to invoke.
 * 
 * <p>This is the heart of the c14n processing sequence, and runs after the
 * {@link SubjectCanonicalizationContext} has been fully populated. It uses the potential flows,
 * and their associated activation conditions to decide how to proceed.</p>
 * 
 * <p>An enhancement added allows use of "inline" functional c14n implementations that
 * don't require the sophistication of a webflow. When an inline bean is executed,
 * its resulting events are relayed back as the result of this action in the case
 * of {@link EventIds#PROCEED_EVENT_ID} or {@link AuthnEventIds#INVALID_SUBJECT},
 * or transformed into {@link AuthnEventIds#RESELECT_FLOW} for any other event.</p>
 *
 * <p>After exhausting all options, {@link AuthnEventIds#NO_POTENTIAL_FLOW} is returned.</p>
 *
 * @event {@link EventIds#PROCEED_EVENT_ID}
 * @event {@link AuthnEventIds#NO_POTENTIAL_FLOW}
 * @event {@link AuthnEventIds#RESELECT_FLOW}
 * @event Selected flow ID to execute
 * @pre <pre>ProfileRequestContext.getSubcontext(SubjectCanonicalizationContext.class) != null</pre>
 */
public class SelectSubjectCanonicalizationFlow extends AbstractSubjectCanonicalizationAction {

    /** Class logger. */
    @Nonnull private final Logger log = LoggerFactory.getLogger(SelectSubjectCanonicalizationFlow.class);

    /** {@inheritDoc} */
    @Override
    protected boolean doPreExecute(@Nonnull final ProfileRequestContext profileRequestContext,
            @Nonnull final SubjectCanonicalizationContext c14nContext) {
        
        if (!super.doPreExecute(profileRequestContext, c14nContext)) {
            return false;
        }
        
        // Detect a previous attempted flow, and move it to the intermediate collection.
        // This will prevent re-selecting the same (probably failed) flow again.
        final SubjectCanonicalizationFlowDescriptor flow = c14nContext.getAttemptedFlow();
        if (flow != null) {
            log.info("{} Moving incomplete c14n flow descriptor {} to intermediate set, reselecting different one",
                    getLogPrefix(), flow.getId());
            c14nContext.getIntermediateFlows().put(flow.ensureId(), c14nContext.getAttemptedFlow());
        }
        
        return true;
    }
    
    /** {@inheritDoc} */
    @Override
    protected void doExecute(@Nonnull final ProfileRequestContext profileRequestContext,
            @Nonnull final SubjectCanonicalizationContext c14nContext) {
        
        final SubjectCanonicalizationFlowDescriptor flow = selectUnattemptedFlow(profileRequestContext, c14nContext);
        if (flow == null) {
            log.error("{} No potential flows left to choose from, c14n will fail", getLogPrefix());
            ActionSupport.buildEvent(profileRequestContext, AuthnEventIds.NO_POTENTIAL_FLOW);
            return;
        }
        
        final SubjectCanonicalizer inline = flow.getImplementation();
        if (inline != null) {
            log.debug("{} Selecting c14n descriptor {} (Inline implementation)", getLogPrefix(), flow.ensureId());
            final String event = inline.apply(c14nContext);
            if (event == EventIds.PROCEED_EVENT_ID || event == AuthnEventIds.INVALID_SUBJECT) {
                ActionSupport.buildEvent(profileRequestContext, event);
            } else {
                log.warn("{} Inline c14n implementation {} failed with event: {}", getLogPrefix(), flow.ensureId(),
                        event);
                // As with flow events, we remap anything else to a reselect signal to iterate the loop
                ActionSupport.buildEvent(profileRequestContext, AuthnEventIds.RESELECT_FLOW);
            }
        } else {
            final String flowId = flow.getFlowId();
            assert flowId != null;
            log.debug("{} Selecting c14n descriptor {} (WebFlow ID: {})", getLogPrefix(), flow.ensureId(),
                    flow.getFlowId());
            ActionSupport.buildEvent(profileRequestContext, flowId);
        }
    }

    /**
     * Select the first potential flow not found in the intermediate flows collection,
     * and that is applicable to the context.
     * 
     * @param profileRequestContext the current IdP profile request context
     * @param c14nContext the current c14n context
     * @return an eligible flow, or null
     */
    @Nullable private SubjectCanonicalizationFlowDescriptor selectUnattemptedFlow(
            @Nonnull final ProfileRequestContext profileRequestContext,
            @Nonnull final SubjectCanonicalizationContext c14nContext) {
        
        for (final SubjectCanonicalizationFlowDescriptor flow : c14nContext.getPotentialFlows().values()) {
            if (!c14nContext.getIntermediateFlows().containsKey(flow.ensureId())) {
                log.debug("{} Checking c14n flow descriptor {} for applicability...", getLogPrefix(),
                        flow.getId());
                c14nContext.setAttemptedFlow(flow);
                if (flow.test(profileRequestContext)) {
                    return flow;
                }
                final Exception ctxException = c14nContext.getException();
                log.debug("{} C14N flow descriptor {} was not applicable: {}", getLogPrefix(), flow.ensureId(),
                        ctxException!= null ? ctxException.getMessage() : "reason unknown");
                c14nContext.setException(null);
                
                // Note that we don't exclude this flow from possible future selection, since one flow
                // could in theory do partial work and change the context such that this flow then applies.
            }
        }
        
        return null;
    }
        
}
