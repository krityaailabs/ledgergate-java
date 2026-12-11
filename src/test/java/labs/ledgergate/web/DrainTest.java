package labs.ledgergate.web;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.springframework.context.SmartLifecycle;

/** 10.3: on shutdown the drain stops first and keeps the server serving for its seconds. */
class DrainTest {

    @Test
    void theDrainHoldsTheShutdownForItsSecondsThenLetsTheWebServerStop() {
        Drain drain = new Drain(1, 5);
        drain.start();
        assertTrue(drain.isRunning());
        long began = System.nanoTime();
        drain.stop();
        long waitedMillis = (System.nanoTime() - began) / 1_000_000;
        assertTrue(waitedMillis >= 1000, "the drain waited only " + waitedMillis + " ms");
        assertFalse(drain.isRunning());
    }

    @Test
    void theDrainStopsBeforeTheWebServerShutsDown() {
        // Spring stops higher phases first; the web server's graceful shutdown runs below the default phase.
        assertEquals(Integer.MAX_VALUE, new Drain(3, 5).getPhase());
        assertTrue(new Drain(3, 5).getPhase() > SmartLifecycle.DEFAULT_PHASE - 1024);
    }
}
