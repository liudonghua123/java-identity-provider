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
package net.shibboleth.idp.metrics.impl;

import java.util.Map;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;

import com.codahale.metrics.Gauge;
import com.codahale.metrics.Metric;
import com.codahale.metrics.MetricFilter;
import com.codahale.metrics.MetricRegistry;
import com.codahale.metrics.MetricSet;

import net.shibboleth.shared.annotation.constraint.NotEmpty;
import net.shibboleth.shared.collection.CollectionSupport;
import net.shibboleth.shared.metrics.LDAPMetricAccumulator;

/** Prototype GuageSet for interrogating LDAPTive Event counts. */
public class LDAPGaugeSet  implements MetricSet, MetricFilter {

    /** Default prefix for metrics. */
    @Nonnull @NotEmpty private static final String DEFAULT_METRIC_NAME = "net.shibboleth.idp.ldap";

    /** The map of gauges. */
    @Nonnull private final Map<String,Metric> gauges;

    /** Constructor. */
    public LDAPGaugeSet(@Nullable LDAPMetricAccumulator metricAccumulator) {
		gauges = CollectionSupport.singletonMap(MetricRegistry.name(DEFAULT_METRIC_NAME),
                new Gauge<LDAPMetricAccumulator>() {
                    public LDAPMetricAccumulator getValue() {
                        return metricAccumulator;
                    }
                });
	}

    /** {@inheritDoc} */
    @Override
    public Map<String, Metric> getMetrics() {
        return gauges;
    }

    /** {@inheritDoc} */
    public boolean matches(final String name, final Metric metric) {
        return gauges.containsKey(name);
    }

}
