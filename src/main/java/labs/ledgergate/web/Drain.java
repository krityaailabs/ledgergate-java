package labs.ledgergate.web;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.SmartLifecycle;
import org.springframework.stereotype.Component;

/**
 * Section 10.3: on SIGTERM readiness is already 503 (Spring publishes that when the context closes). This bean
 * stops first (highest phase), keeps the server serving for the drain, then lets the web server shut down
 * gracefully. 3 s drain + 5 s for calls in flight = 8 s, inside Cloud Run's 10 s.
 */
@Component
public class Drain implements SmartLifecycle {

    private static final Log LOG = LogFactory.getLog("ledgergate.lifecycle");

    private final long drainSeconds;
    private final long shutdownSeconds;
    private volatile boolean running;

    public Drain(@Value("${ledgergate.drain-seconds:3}") long drainSeconds,
            @Value("${LEDGERGATE_SHUTDOWN_TIMEOUT_SECONDS:5}") long shutdownSeconds) {
        this.drainSeconds = drainSeconds;
        this.shutdownSeconds = shutdownSeconds;
    }

    @Override
    public void start() {
        running = true;
    }

    @Override
    public void stop() {
        running = false;
        LOG.warn("shutdown requested: readiness is now 503; draining for " + drainSeconds + "s");
        try {
            Thread.sleep(drainSeconds * 1000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        LOG.warn("drain over: no new connections; up to " + shutdownSeconds + "s for calls in flight");
    }

    @Override
    public boolean isRunning() {
        return running;
    }

    @Override
    public int getPhase() {
        return Integer.MAX_VALUE;
    }
}
