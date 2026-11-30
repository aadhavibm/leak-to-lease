package org.springframework.samples.petclinic.vault;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.SQLTransientConnectionException;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import org.hsqldb.jdbc.JDBCDataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.health.contributor.Status;
import org.springframework.jdbc.datasource.DelegatingDataSource;
import org.springframework.vault.core.lease.SecretLeaseContainer;
import org.springframework.vault.core.lease.domain.Lease;
import org.springframework.vault.core.lease.domain.RequestedSecret;
import org.springframework.vault.core.lease.event.SecretLeaseCreatedEvent;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

class RotatingVaultDataSourceRolloverTest {

    @Test
    void retiresOldPhysicalConnectionThatEntersThePoolAfterRotationAndExpiry() throws Exception {
        String url = "jdbc:hsqldb:mem:" + UUID.randomUUID();
        JDBCDataSource database = new JDBCDataSource();
        database.setUrl(url);
        CountDownLatch authenticated = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicLong time = new AtomicLong(1000);
        RequestedSecret requested = RequestedSecret.rotating("database/creds/customers");
        var executor = Executors.newSingleThreadExecutor();
        try (var admin = DriverManager.getConnection(url, "SA", "");
                var sql = admin.createStatement();
                var source = new RotatingVaultDataSource(mock(SecretLeaseContainer.class), requested, time::get)) {
            sql.execute("CREATE USER FIRSTUSER PASSWORD 'synthetic-first' ADMIN");
            sql.execute("CREATE USER SECONDUSER PASSWORD 'synthetic-second' ADMIN");
            source.setDataSource(new DelegatingDataSource(database) {
                @Override
                public Connection getConnection(String username, String password) throws SQLException {
                    Connection connection = super.getConnection(username, password);
                    if ("FIRSTUSER".equals(username)) {
                        authenticated.countDown();
                        try {
                            if (!release.await(10, TimeUnit.SECONDS)) {
                                connection.close();
                                throw new SQLException("Timed out waiting to release synthetic login.");
                            }
                        } catch (InterruptedException interrupted) {
                            Thread.currentThread().interrupt();
                            connection.close();
                            throw new SQLException("Synthetic login interrupted.");
                        }
                    }
                    return connection;
                }
            });
            source.setMinimumIdle(0);
            source.setMaximumPoolSize(1);
            source.setConnectionTimeout(3000);
            source.setInitializationFailTimeout(-1);
            source.onLeaseEvent(created(requested, "first", "FIRSTUSER", "synthetic-first", 30));
            var pending = executor.submit(() -> source.getConnection());
            try {
                assertThat(authenticated.await(5, TimeUnit.SECONDS)).isTrue();
                source.onLeaseEvent(created(requested, "second", "SECONDUSER", "synthetic-second", 120));
                time.addAndGet(Duration.ofSeconds(31).toNanos());
                release.countDown();
                try (var late = pending.get(5, TimeUnit.SECONDS); var query = late.createStatement();
                        var result = query.executeQuery("VALUES CURRENT_USER")) {
                    assertThat(result.next()).isTrue();
                    assertThat(result.getString(1)).isEqualTo("SECONDUSER");
                }
                assertThat(source.leaseHealth().getStatus()).isEqualTo(Status.UP);
                try (var fresh = source.getConnection(); var query = fresh.createStatement();
                        var result = query.executeQuery("VALUES CURRENT_USER")) {
                    assertThat(result.next()).isTrue();
                    assertThat(result.getString(1)).isEqualTo("SECONDUSER");
                }
            } finally {
                release.countDown();
            }
        } finally {
            release.countDown();
            executor.shutdownNow();
            assertThat(executor.awaitTermination(5, TimeUnit.SECONDS)).isTrue();
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    @Timeout(5)
    void repeatedRotationsCannotRestartTheOriginalAcquisitionBudget(boolean rotateLastConnection) throws Exception {
        String url = "jdbc:hsqldb:mem:" + UUID.randomUUID();
        JDBCDataSource database = new JDBCDataSource();
        database.setUrl(url);
        AtomicLong acquisitionTime = new AtomicLong();
        AtomicInteger logins = new AtomicInteger();
        RequestedSecret requested = RequestedSecret.rotating("database/creds/customers");
        try (var admin = DriverManager.getConnection(url, "SA", "");
                var sql = admin.createStatement();
                var source = new RotatingVaultDataSource(mock(SecretLeaseContainer.class), requested,
                    () -> 1000, acquisitionTime::get)) {
            sql.execute("CREATE USER FIRSTUSER PASSWORD 'synthetic-first' ADMIN");
            source.setDataSource(new DelegatingDataSource(database) {
                @Override
                public Connection getConnection(String username, String password) throws SQLException {
                    Connection connection = super.getConnection(username, password);
                    int login = logins.incrementAndGet();
                    acquisitionTime.addAndGet(Duration.ofSeconds(1).toNanos());
                    if (rotateLastConnection || login < 3) {
                        source.onLeaseEvent(created(requested, "rotation-" + login,
                            "FIRSTUSER", "synthetic-first", 120));
                    }
                    return connection;
                }
            });
            source.setMinimumIdle(0);
            source.setMaximumPoolSize(1);
            source.setConnectionTimeout(2500);
            source.setInitializationFailTimeout(-1);
            source.onLeaseEvent(created(requested, "first", "FIRSTUSER", "synthetic-first", 120));

            assertThatThrownBy(source::getConnection)
                .isInstanceOf(SQLTransientConnectionException.class)
                .hasMessage("Timed out acquiring a current Vault database connection.");
            assertThat(logins.get()).isEqualTo(3);
            assertThat(source.leaseHealth().getStatus()).isEqualTo(Status.UP);
        }
    }

    private static SecretLeaseCreatedEvent created(RequestedSecret requested, String id, String username,
            String password, int seconds) {
        return new SecretLeaseCreatedEvent(requested, Lease.of(id, Duration.ofSeconds(seconds), true),
            Map.of("username", username, "password", password));
    }
}
