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

package net.shibboleth.idp.authn.context.logic;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Collectors;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;

import org.opensaml.profile.context.ProfileRequestContext;

import net.shibboleth.idp.authn.AuthenticationResult;
import net.shibboleth.idp.authn.context.AuthenticationContext;
import net.shibboleth.idp.authn.context.SubjectContext;
import net.shibboleth.idp.authn.principal.AuthenticationResultPrincipal;
import net.shibboleth.shared.collection.CollectionSupport;

/**
 * Base class for predicates that operate on {@link AuthenticationResult} instances.
 * 
 * <p>This layer handles accessing active results and filters by flow ID,
 * subsequently invoking a checker method for each result. Both OR and AND semantics
 * are supported across multiple results.</p>
 * 
 * <p>An empty result list evaluates to false regardless of those semantics.</p>
 * 
 * <p>If no flows are specified, then only the absence of any results will
 * result in a true outcome.</p>
 * 
 * @since 5.2.0
 */
public abstract class AbstractAuthenticationResultPredicate implements Predicate<ProfileRequestContext> {
    
    /** Whether to pull results from {@link AuthenticationContext} instead of {@link SubjectContext}. */
    private boolean includeIntermediateResults;
    
    /** Flow IDs to filter results against, ignoring the others. */
    @Nonnull private Set<String> includedFlows;
        
    /** Constructor. */
    public AbstractAuthenticationResultPredicate() {
        includedFlows = CollectionSupport.emptySet();
    }
    
    /**
     * Gets whether pull results from {@link AuthenticationContext} instead of {@link SubjectContext}.
     * 
     * @return as above
     */
    public boolean isIncludeIntermediateResults() {
        return includeIntermediateResults;
    }
    
    /**
     * Sets whether pull results from {@link AuthenticationContext} instead of {@link SubjectContext}.
     * 
     * <p>Defaults to false, meaning reliance only on {@link SubjectContext}.
     * 
     * @param flag flag to set
     */
    public void setIncludeIntermediateResults(final boolean flag) {
        includeIntermediateResults = flag;
    }
    
    /**
     * Gets the specific flow IDs (with the "authn/" prefix added) to pull results from, ignoring others.
     * 
     * @return as above
     */
    @Nonnull public Set<String> getIncludedFlows() {
        return includedFlows;
    }
    
    /**
     * Sets specific flow IDs (minus the "authn/" prefix) to pull results from, ignoring others.
     * 
     * @param flows flow IDs to include in evaluation of condition
     */
    public void setIncludedFlows(@Nullable final Collection<String> flows) {
       if (flows != null) {
           includedFlows = flows.stream()
                   .map(s -> {
                       return "authn/" + s;
                       })
                   .collect(CollectionSupport.nonnullCollector(Collectors.toUnmodifiableSet())).get();
       } else {
           includedFlows = CollectionSupport.emptySet();
       }
    }
    
    /** {@inheritDoc} */
    public boolean test(@Nullable final ProfileRequestContext input) {
        
        if (input == null) {
            return false;
        }
        
        return getAuthenticationResults(input).stream().anyMatch(ar -> {
            assert ar != null;
            return doMatch(input, ar);
        });
    }
    
    /**
     * Extract all of the relevant results from either the active {@link AuthenticationContext} or
     * {@link SubjectContext} as directed, including any nested results such as found with the MFA flow.
     * 
     * @param profileRequestContext profile request context
     * 
     * @return filtered results
     */
    @Nonnull protected Collection<AuthenticationResult> getAuthenticationResults(
            @Nonnull final ProfileRequestContext profileRequestContext) {
        
        if (includedFlows.isEmpty()) {
            return CollectionSupport.emptyList();
        }
        
        final Collection<AuthenticationResult> filtered = new ArrayList<>();
        
        final Map<String,AuthenticationResult> results;
        if (includeIntermediateResults) {
            final AuthenticationContext authContext = profileRequestContext.getSubcontext(AuthenticationContext.class);
            results = authContext != null ? authContext.getActiveResults() : CollectionSupport.emptyMap();
        } else {
            final SubjectContext subjectContext = profileRequestContext.getSubcontext(SubjectContext.class);
            results = subjectContext != null ? subjectContext.getAuthenticationResults() : CollectionSupport.emptyMap();
        }

        results.values().forEach(result -> {
            if (includedFlows.contains(result.getAuthenticationFlowId())) {
                filtered.add(result);
            }
            
            final Set<AuthenticationResultPrincipal> nested =
                    result.getSubject().getPrincipals(AuthenticationResultPrincipal.class);
            filtered.addAll(
                    nested.stream().map(AuthenticationResultPrincipal::getAuthenticationResult).filter(ar -> {
                            return includedFlows.contains(ar.getAuthenticationFlowId());
                        }).collect(CollectionSupport.nonnullCollector(Collectors.toUnmodifiableList())).get()
                    );
        });
        
        return filtered;
    }
    
    /**
     * Evaluate an {@link AuthenticationResult} for a match.
     * 
     * <p>The default evaluation is simply that its existence is sufficient, but subclasses
     * may override for more specific cases.</p>
     * 
     * @param profileRequestContext profile request context
     * @param result result to evaluate
     * 
     * @return true iff the subclass deems this a matching result
     */
    protected abstract boolean doMatch(@Nonnull final ProfileRequestContext profileRequestContext,
            @Nonnull final AuthenticationResult result);
    
}