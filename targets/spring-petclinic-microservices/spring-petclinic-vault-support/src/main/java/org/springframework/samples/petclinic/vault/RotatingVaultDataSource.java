package org.springframework.samples.petclinic.vault;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLTransientConnectionException;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.LongSupplier;
import javax.sql.DataSource;

import com.zaxxer.hikari.HikariDataSource;
import com.zaxxer.hikari.HikariPoolMXBean;
import com.zaxxer.hikari.pool.HikariPool;
import com.zaxxer.hikari.util.Credentials;
import com.zaxxer.hikari.util.DriverDataSource;
import com.zaxxer.hikari.util.PropertyElf;
import com.zaxxer.hikari.util.UtilityElf;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.boot.health.contributor.Health;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.jdbc.datasource.DelegatingDataSource;
import org.springframework.jdbc.datasource.lookup.JndiDataSourceLookup;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.cloud.vault.config.VaultProperties;
import org.springframework.util.StringUtils;
import org.springframework.vault.authentication.SessionManager;
import org.springframework.vault.authentication.event.AuthenticationEventMulticaster;
import org.springframework.vault.core.VaultOperations;
import org.springframework.vault.core.lease.SecretLeaseContainer;
import org.springframework.vault.core.lease.LeaseEndpoints;
import org.springframework.vault.core.lease.domain.RequestedSecret;
import org.springframework.vault.core.lease.domain.Lease;
import org.springframework.vault.core.lease.event.AfterSecretLeaseRenewedEvent;
import org.springframework.vault.core.lease.event.LeaseErrorListener;
import org.springframework.vault.core.lease.event.LeaseListener;
import org.springframework.vault.core.lease.event.SecretLeaseCreatedEvent;
import org.springframework.vault.core.lease.event.SecretLeaseEvent;
import org.springframework.vault.core.lease.event.SecretLeaseExpiredEvent;
import org.springframework.vault.support.LeaseStrategy;

public class RotatingVaultDataSource extends HikariDataSource
        implements InitializingBean, LeaseListener, LeaseErrorListener {

    private static final Logger log = LoggerFactory.getLogger(RotatingVaultDataSource.class);
    private final SecretLeaseContainer leases;
    private final RequestedSecret requested;
    private final LongSupplier nanoTime;
    private final LongSupplier acquisitionTime;
    private final AtomicBoolean maintaining = new AtomicBoolean();
    private final ScheduledExecutorService recovery = Executors.newSingleThreadScheduledExecutor(task -> {
        Thread thread = new Thread(task, "vault-database-pool-recovery");
        thread.setDaemon(true);
        return thread;
    });
    private volatile long expiresAt;
    private volatile long rolloverWindow;
    private volatile Lease currentLease;
    private volatile boolean initialized;
    private volatile Thread rotatingThread;
    private long credentialGeneration;
    private boolean trackingConnections;
    private AuthenticationEventMulticaster authenticationEvents;

    private interface ConnectionGeneration {
        long generation();
    }

    RotatingVaultDataSource(VaultOperations operations, ConfigurableEnvironment environment, SessionManager sessionManager) {
        this(new SecretLeaseContainer(operations), RequestedSecret.rotating(
            environment.getRequiredProperty("spring.cloud.vault.database.backend")
                + "/creds/" + environment.getRequiredProperty("spring.cloud.vault.database.role")),
            System::nanoTime);
        if (sessionManager instanceof AuthenticationEventMulticaster events) {
            authenticationEvents = events;
        }
        VaultProperties.ConfigLifecycle lifecycle = Binder.get(environment)
            .bind("spring.cloud.vault.config.lifecycle", VaultProperties.ConfigLifecycle.class)
            .orElseGet(VaultProperties.ConfigLifecycle::new);
        if (lifecycle.getMinRenewal() != null) {
            leases.setMinRenewal(lifecycle.getMinRenewal());
        }
        if (lifecycle.getExpiryThreshold() != null) {
            leases.setExpiryThreshold(lifecycle.getExpiryThreshold());
        }
    }

    RotatingVaultDataSource(SecretLeaseContainer leases, RequestedSecret requested, LongSupplier nanoTime) {
        this(leases, requested, nanoTime, System::nanoTime);
    }

    RotatingVaultDataSource(SecretLeaseContainer leases, RequestedSecret requested, LongSupplier nanoTime,
            LongSupplier acquisitionTime) {
        this.leases = leases;
        this.requested = requested;
        this.nanoTime = nanoTime;
        this.acquisitionTime = acquisitionTime;
        if (requested.getMode() != RequestedSecret.Mode.ROTATE) {
            throw new IllegalStateException("Vault database secrets must use rotating lease metadata.");
        }
    }

    @Override
    public void afterPropertiesSet() {
        leases.setLeaseStrategy(LeaseStrategy.retainOnError());
        leases.setLeaseEndpoints(LeaseEndpoints.Leases);
        leases.addLeaseListener(this);
        leases.addErrorListener(this);
        try {
            leases.addRequestedSecret(requested);
            leases.afterPropertiesSet();
            leases.start();
            if (!usable()) {
                throw new IllegalStateException("Vault did not provide a usable database lease.");
            }
            if (authenticationEvents != null) {
                // Attach only after native bootstrap has installed its scheduler and initial lease.
                authenticationEvents.addAuthenticationListener(leases.getAuthenticationListener());
                authenticationEvents.addErrorListener(leases.getAuthenticationErrorListener());
            }
            initialized = true;
            recovery.scheduleWithFixedDelay(this::maintainLease, 1, 1, TimeUnit.SECONDS);
        } catch (RuntimeException error) {
            close();
            throw new IllegalStateException("Managed Vault database pool initialization failed.");
        }
    }

    @Override
    public synchronized void onLeaseEvent(SecretLeaseEvent event) {
        if (!event.getSource().getPath().equals(requested.getPath())) {
            return;
        }
        if (event instanceof SecretLeaseCreatedEvent created) {
            Object username = created.getSecrets().get("username");
            Object password = created.getSecrets().get("password");
            if (!(username instanceof String user) || !StringUtils.hasText(user)
                    || !(password instanceof String secret) || !StringUtils.hasText(secret)
                    || !event.getLease().hasLeaseId() || event.getLease().getLeaseDuration().isZero()
                    || event.getLease().getLeaseDuration().isNegative()) {
                expiresAt = 0;
                log.error("VAULT_DATABASE_CREDENTIALS_INVALID");
                return;
            }
            setCredentials(Credentials.of(user, secret));
            credentialGeneration++;
            currentLease = event.getLease();
            extend(event.getLease().getLeaseDuration());
            HikariPoolMXBean pool = getHikariPoolMXBean();
            if (pool != null) {
                pool.softEvictConnections();
            }
        } else if (currentLease != null && currentLease.getLeaseId().equals(event.getLease().getLeaseId())) {
            if (event instanceof AfterSecretLeaseRenewedEvent) {
                // RetainOnError republishes the same Lease; it is not a successful server renewal.
                if (event.getLease() != currentLease) {
                    currentLease = event.getLease();
                    extend(event.getLease().getLeaseDuration());
                }
            } else if (event instanceof SecretLeaseExpiredEvent) {
                // Manual rotation also emits expiry on acquisition failure, before the old TTL ends.
                if (Thread.currentThread() != rotatingThread || nanoTime.getAsLong() >= expiresAt) {
                    expiresAt = 0;
                }
            }
        }
    }

    private void extend(Duration duration) {
        long remaining = duration.toNanos();
        expiresAt = nanoTime.getAsLong() + remaining;
        rolloverWindow = Math.min(TimeUnit.SECONDS.toNanos(5), remaining / 3);
    }

    @Override
    public void onLeaseError(SecretLeaseEvent event, Exception error) {
        if (event.getSource().getPath().equals(requested.getPath())) {
            log.warn("VAULT_DATABASE_LEASE_OPERATION_FAILED");
        }
    }

    void maintainLease() {
        if (isClosed() || !initialized || nanoTime.getAsLong() < expiresAt - rolloverWindow
                || !maintaining.compareAndSet(false, true)) {
            return;
        }
        try {
            rotatingThread = Thread.currentThread();
            try {
                leases.rotate(requested);
            } catch (IllegalStateException terminalLease) {
                // A failed terminal replacement leaves Lease.none(), which cannot be rotated.
                // Restart only this single-request container, retaining native scheduling.
                leases.stop();
                leases.start();
            }
        } catch (RuntimeException error) {
            log.warn("VAULT_DATABASE_REACQUISITION_FAILED ({})", error.getClass().getSimpleName());
        } finally {
            rotatingThread = null;
            maintaining.set(false);
        }
    }

    private boolean usable() {
        return currentLease != null && nanoTime.getAsLong() < expiresAt && !isClosed();
    }

    public Health leaseHealth() {
        return usable() ? Health.up().build()
            : Health.down().withDetail("reason", "NO_USABLE_DATABASE_LEASE").build();
    }

    @Override
    public Connection getConnection() throws SQLException {
        long started = acquisitionTime.getAsLong();
        long budget = TimeUnit.MILLISECONDS.toNanos(getConnectionTimeout());
        synchronized (this) {
            if (!usable()) {
                throw new SQLTransientConnectionException("No usable Vault database lease is available.");
            }
            trackConnections();
        }
        Connection connection = super.getConnection();
        while (true) {
            synchronized (this) {
                if (usable() && connection.unwrap(ConnectionGeneration.class).generation() == credentialGeneration
                        && acquisitionTime.getAsLong() - started < budget) {
                    return connection;
                }
            }
            // Eviction alone can miss physical logins still being created during rotation.
            evictConnection(connection);
            connection.close();
            synchronized (this) {
                if (!usable()) {
                    throw new SQLTransientConnectionException("No usable Vault database lease is available.");
                }
            }
            long remaining = budget - (acquisitionTime.getAsLong() - started);
            if (remaining <= 0) {
                throw new SQLTransientConnectionException("Timed out acquiring a current Vault database connection.");
            }
            // Reuse the original deadline, not another full Hikari connection timeout.
            connection = ((HikariPool) getHikariPoolMXBean())
                .getConnection(TimeUnit.NANOSECONDS.toMillis(remaining));
        }
    }

    private void trackConnections() {
        if (trackingConnections) {
            return;
        }
        validate();
        DataSource delegate = getDataSource();
        if (delegate == null && getDataSourceClassName() != null) {
            delegate = UtilityElf.createInstance(getDataSourceClassName(), DataSource.class);
            PropertyElf.setTargetFromProperties(delegate, getDataSourceProperties());
        }
        if (delegate == null && getJdbcUrl() != null) {
            delegate = new DriverDataSource(getJdbcUrl(), getDriverClassName(), getDataSourceProperties(), null, null);
        }
        if (delegate == null) {
            delegate = new JndiDataSourceLookup().getDataSource(getDataSourceJNDI());
        }
        setDataSource(new DelegatingDataSource(delegate) {
            @Override
            public Connection getConnection() throws SQLException {
                Credentials credentials;
                long generation;
                synchronized (RotatingVaultDataSource.this) {
                    credentials = getCredentials();
                    generation = credentialGeneration;
                }
                Connection physical = super.getConnection(credentials.getUsername(), credentials.getPassword());
                return (Connection) Proxy.newProxyInstance(RotatingVaultDataSource.class.getClassLoader(),
                    new Class<?>[] {Connection.class, ConnectionGeneration.class}, (proxy, method, args) -> {
                        if (method.getDeclaringClass() == ConnectionGeneration.class) {
                            return generation;
                        }
                        if (method.getName().equals("equals")) {
                            return proxy == args[0];
                        }
                        if (method.getName().equals("hashCode")) {
                            return System.identityHashCode(proxy);
                        }
                        try {
                            return method.invoke(physical, args);
                        } catch (InvocationTargetException error) {
                            throw error.getCause();
                        }
                    });
            }

            @Override
            public Connection getConnection(String username, String password) throws SQLException {
                // Snapshot credentials and generation together, not Hikari's earlier credential read.
                return getConnection();
            }
        });
        trackingConnections = true;
    }

    @Override
    public void close() {
        if (isClosed()) {
            return;
        }
        initialized = false;
        recovery.shutdownNow();
        if (authenticationEvents != null) {
            authenticationEvents.removeAuthenticationListener(leases.getAuthenticationListener());
            authenticationEvents.removeErrorListener(leases.getAuthenticationErrorListener());
        }
        leases.removeLeaseListener(this);
        leases.removeLeaseErrorListener(this);
        super.close();
        try {
            leases.destroy();
        } catch (Exception error) {
            log.warn("VAULT_DATABASE_LEASE_CLEANUP_FAILED");
        }
    }
}
