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

package net.shibboleth.idp.authn;

import java.util.function.Function;

import javax.annotation.concurrent.ThreadSafe;

import org.opensaml.profile.action.EventIds;

import net.shibboleth.idp.authn.context.SubjectCanonicalizationContext;

/**
 * Marker interface for the ability to perform subject canonicalization "inline" without
 * leveraging the Spring Webflow layer.
 * 
 * <p>Most c14n implementations are functional and don't involve a user interface or views
 * and do not need the full capability of SWF. Some implementations may choose to leverage
 * it for code modularity or reuse reasons.</p>
 * 
 * <p>The output of this function is a SWF event string ({@link EventIds#PROCEED_EVENT_ID}
 * on success), an event string on failure, or null to indicate this implementaton
 * is inapplicable to the input and so did not run.</p>
 * 
 * @since 5.2.0
 */
@ThreadSafe
public interface SubjectCanonicalizer extends Function<SubjectCanonicalizationContext,String> {

}