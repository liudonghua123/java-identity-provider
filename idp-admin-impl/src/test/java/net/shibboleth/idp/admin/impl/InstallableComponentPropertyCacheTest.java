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

import static org.testng.Assert.assertEquals;

import java.io.FileOutputStream;
import java.io.IOException;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Properties;

import org.apache.hc.client5.http.classic.HttpClient;
import org.opensaml.security.httpclient.HttpClientSecurityParameters;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

import net.shibboleth.shared.collection.CollectionSupport;
import net.shibboleth.shared.component.ComponentInitializationException;
import net.shibboleth.shared.httpclient.HttpClientBuilder;

@SuppressWarnings("javadoc")
public class InstallableComponentPropertyCacheTest {

    private Path outputFile;
    private final String KEY = "key";
    private List<URL> urls;
    private HttpClientSecurityParameters dummyParams;
    private HttpClient dummyClient;

    @BeforeClass public void setupURL() throws Exception {
        outputFile = Files.createTempFile("InstallableComponentPropertyCacheTest", "tmp");
        urls = CollectionSupport.singletonList(new URL(outputFile.toUri().toASCIIString()));
        dummyClient = new HttpClientBuilder().buildClient();
        dummyParams = new HttpClientSecurityParameters();
    }

    @AfterClass public void cleanupFile() throws IOException {
        Files.delete(outputFile);
    }

    private void writeFile(final String value) throws IOException {
        final Properties p = new Properties();
        p.put(KEY, value);
        try(final FileOutputStream f = new FileOutputStream(outputFile.toFile())) {
            p.store(f, "Comment");
        }
    }

    @Test public void testNone() throws IOException, ComponentInitializationException {

        writeFile("none");
        final InstallableComponentPropertyCache cache = new InstallableComponentPropertyCache();
        cache.setCacheLife(Duration.ZERO);
        cache.initialize();
        final Properties info = cache.loadInfo(urls, dummyClient, dummyParams);
        assert info != null;
        assertEquals(info.get(KEY), "none");
    }

    @Test public void testFiveSeconds() throws IOException, ComponentInitializationException, InterruptedException {
        writeFile("pre5secs");
        final InstallableComponentPropertyCache cache = new InstallableComponentPropertyCache();
        cache.setCacheLife(Duration.ofSeconds(5));
        cache.initialize();
        Properties info = cache.loadInfo(urls, dummyClient, dummyParams);
        assert info != null;
        assertEquals(info.get(KEY), "pre5secs");
        writeFile("post5secs");
        info = cache.loadInfo(urls, dummyClient, dummyParams);
        assert info != null;
        assertEquals(info.get(KEY), "pre5secs");
        Thread.sleep(1000*6);
        info = cache.loadInfo(urls, dummyClient, dummyParams);
        assert info != null;
        assertEquals(info.get(KEY), "post5secs");
    }

    @Test public void testOneHour() throws IOException, ComponentInitializationException, InterruptedException {
        writeFile("prehour");
        final InstallableComponentPropertyCache cache = new InstallableComponentPropertyCache();
        cache.setCacheLife(Duration.ofMinutes(60));
        cache.initialize();
        Properties info = cache.loadInfo(urls, dummyClient, dummyParams);
        assert info != null;
        assertEquals(info.get(KEY), "prehour");
        writeFile("posthour");
        info = cache.loadInfo(urls, dummyClient, dummyParams);
        assert info != null;
        assertEquals(info.get(KEY), "prehour");
        Thread.sleep(1000*6);
        info = cache.loadInfo(urls, dummyClient, dummyParams);
        assert info != null;
        assertEquals(info.get(KEY), "prehour");
    }

}