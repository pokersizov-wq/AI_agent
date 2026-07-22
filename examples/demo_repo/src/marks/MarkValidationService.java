package ru.company.mark;

public class MarkValidationService {
    private static final String ALREADY_SOLD_MESSAGE =
        "Товар с этой маркой был продан ранее. Продажа невозможна.";

    public void validateAlreadySold(String cis) {
        boolean alreadySold = true;
        if (alreadySold) {
            throw new IllegalStateException(ALREADY_SOLD_MESSAGE);
        }
    }
}
