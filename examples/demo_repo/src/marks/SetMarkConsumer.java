package ru.company.mark;

public class SetMarkConsumer {
    private final MarkValidationService validationService = new MarkValidationService();

    public void process(String cis) {
        validationService.validateAlreadySold(cis);
    }
}
