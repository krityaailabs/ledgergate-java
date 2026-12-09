package labs.ledgergate;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class LedgerGateApplication {

    public static void main(String[] args) {
        // The JDK HTTP client refuses a Host header unless it is allowed here, before the first client is made.
        // CardsClient sends one when it calls Keycloak by its compose service name; see the comment there.
        System.setProperty("jdk.httpclient.allowRestrictedHeaders", "host");
        SpringApplication.run(LedgerGateApplication.class, args);
    }
}
