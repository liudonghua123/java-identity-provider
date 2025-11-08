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

package net.shibboleth.idp.admin.impl;

import java.net.URL;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;

import org.apache.hc.client5.http.classic.HttpClient;
import org.opensaml.security.httpclient.HttpClientSecurityParameters;
import org.slf4j.Logger;

import net.shibboleth.profile.installablecomponent.InstallableComponentSupport;
import net.shibboleth.shared.annotation.constraint.NonnullAfterInit;
import net.shibboleth.shared.collection.Pair;
import net.shibboleth.shared.component.AbstractIdentifiableInitializableComponent;
import net.shibboleth.shared.component.ComponentInitializationException;
import net.shibboleth.shared.logic.Constraint;
import net.shibboleth.shared.primitive.LoggerFactory;

/**
 * A caching shim on top of {@link InstallableComponentSupport#loadInfo(List, HttpClient, HttpClientSecurityParameters)}.
 */
public class InstallableComponentPropertyCache extends AbstractIdentifiableInitializableComponent {

    /** Logger. */
    @Nonnull private final Logger log = LoggerFactory.getLogger(InstallableComponentPropertyCache.class);

    /** The cache. */
    @Nonnull private final Map<URL, Pair<Instant, Properties> > cache = new HashMap<>(); 

    /**
     * How long before a cached entry expires.
     */
    @NonnullAfterInit private Duration cacheLife;

    /** Set {@link #cacheLife}.
     * @param howLong what to set
     */
    public void setCacheLife(@Nullable Duration howLong) {
        cacheLife = Constraint.isNotNull(howLong, "Duration cache life should be non null");
        Constraint.isTrue(!howLong.isNegative(), "Duration cache life should be positive");
        log.debug("Setting a delay of {} minutes", cacheLife.toMinutes());
    }

    @Override
    protected void doInitialize() throws ComponentInitializationException {
        Constraint.isNotNull(cacheLife, "Duration cache life was not set");
    }

    /** Provide a shim on top of {@link InstallableComponentSupport#loadInfo(List, HttpClient, HttpClientSecurityParameters)}.
     * We use the first URL in the list as the cache key.
     * @param updateURLs where to look
     * @param client the http client to use
     * @param securityParameters the HttpClientSecurityParameters, if any
     * @return the property files for the component.
     */
    @Nullable public Properties loadInfo(@Nonnull final List<URL> updateURLs,
                 @Nonnull final HttpClient client,
                 @Nullable final HttpClientSecurityParameters securityParameters) {

        log.trace("Looking for {}", updateURLs);
        if (updateURLs.isEmpty() || cacheLife.isZero()) {
            log.trace("No Key or zero cachelife");
            return InstallableComponentSupport.loadInfo(updateURLs, client, securityParameters);
        }

        final Instant now = Instant.now();
        final Pair<Instant, Properties> cachedValue = cache.get(updateURLs.get(0));

        if (cachedValue != null) {
            log.trace("Cache hit, expired {} (now {})", cachedValue.getFirst(), now);
            // if it expires after now
            if (cachedValue.getFirst().isAfter(now)) {
                return cachedValue.getSecond();
            }
        }

        final Properties result = InstallableComponentSupport.loadInfo(updateURLs, client, securityParameters);
        final Instant expires = now.plus(cacheLife);
        log.trace("Caching , expires {}", expires);
        cache.put(updateURLs.get(0), new Pair<>(expires, result));
        return result;
    }
}
