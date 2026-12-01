package org.springframework.samples.petclinic.vets.system;

import java.nio.file.Path;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.cache.concurrent.ConcurrentMapCacheManager;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.io.FileSystemResource;
import org.springframework.mock.env.MockEnvironment;

import static org.assertj.core.api.Assertions.assertThat;

class CacheConfigTest {

    @ParameterizedTest
    @ValueSource(strings = {"", "mysql", "production", "test"})
    void cachesOutsideTestsWithoutImplicitProductionActivation(String profile) throws Exception {
        var documents = new YamlPropertySourceLoader().load("vets",
            new FileSystemResource(Path.of("src/main/resources/application.yml")));
        try (var context = new AnnotationConfigApplicationContext()) {
            context.setEnvironment(new MockEnvironment());
            var environment = context.getEnvironment();
            environment.getPropertySources().addLast(documents.get(0));
            if (!profile.isEmpty()) {
                environment.setActiveProfiles(profile);
            }
            assertThat(environment.getProperty("spring.profiles.active")).isNull();
            assertThat(environment.getProperty("petclinic.profiles.active")).isNull();
            assertThat(environment.getProperty("petclinic.vault.database.enabled")).isEqualTo("true");
            context.registerBean("cacheManager", ConcurrentMapCacheManager.class,
                () -> new ConcurrentMapCacheManager(environment.getRequiredProperty("spring.cache.cache-names")));
            context.register(CacheConfig.class, CachedLookup.class);
            context.refresh();

            var lookup = context.getBean(CachedLookup.class);
            assertThat(lookup.find()).isEqualTo(1);
            assertThat(lookup.find()).isEqualTo("test".equals(profile) ? 2 : 1);
            assertThat(environment.getActiveProfiles()).containsExactly(profile.isEmpty() ? new String[0] : new String[] {profile});
        }
    }

    public static class CachedLookup {
        private int calls;

        @Cacheable("vets")
        public int find() {
            return ++calls;
        }
    }
}
