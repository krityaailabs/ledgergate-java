package labs.ledgergate.tools;

import org.springframework.ai.mcp.annotation.McpTool;
import org.springframework.ai.mcp.annotation.context.McpModernRequestContext;
import org.springframework.stereotype.Component;

import labs.ledgergate.bank.CardList;
import labs.ledgergate.security.CardsClient;
import labs.ledgergate.security.SignedInUser;

/** Card tools: the signed-in customer's cards, from the bank's Cards service. */
@Component
public class CardTools {

    static final String CARDS_UNAVAILABLE = "The Cards service is unavailable. Try again later.";

    private final CardsClient cards;

    public CardTools(CardsClient cards) {
        this.cards = cards;
    }

    @McpTool(name = "list_cards",
            title = "List your cards",
            description = "List the signed-in customer's cards: id, account, type, last four digits and status. "
                    + "Use it when the customer asks about their cards, for example whether one is blocked. "
                    + "It takes no arguments: the cards are the signed-in customer's own.",
            generateOutputSchema = true,
            annotations = @McpTool.McpAnnotations(title = "List your cards",
                    readOnlyHint = true, destructiveHint = false,
                    idempotentHint = true, openWorldHint = false))
    public CardList listCards(McpModernRequestContext ctx) {
        AccountTools.ownCustomer(ctx);                  // the sign-in must be linked to a customer
        String token = SignedInUser.token(ctx);         // present on every request that reaches a tool
        try {
            return new CardList(cards.cardsFor(token, SignedInUser.trace(ctx)));
        }
        catch (CardsClient.Unavailable e) {
            throw new RecoverableToolError(CARDS_UNAVAILABLE);
        }
    }
}
