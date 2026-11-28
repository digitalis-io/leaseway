# Requesting and revoking database credentials. Each scenario has its own
# session (see auth.feature) so they run in parallel. Credentials are
# in-memory in the backend; the sign-in step's cleanup signs out, which
# revokes anything a scenario left behind.
# The password is never sent to the browser, so there is nothing in the page to
# assert against; that rule is covered by the backend tests.
# The "denied" role exists in the dev stack to cover a policy refusal.
Feature: Database credentials

  Background:
    Given I am signed in as "alice"

  Scenario: Getting credentials shows the user name and the time left
    When I get credentials for role "readonly"
    Then a credential card shows a generated user name
    And the card shows a time left of at most 2:00

  Scenario: A role the policy denies shows a clear error
    When I get credentials for role "denied"
    Then I see the message "Your policy does not allow reading database/creds/denied."
    And no credential card is shown

  Scenario: Revoking a credential removes it and revokes the lease
    Given I have credentials for role "readonly"
    When I revoke the credential
    Then no credential card is shown
    And the backend has revoked that lease

  Scenario: A credential shows as expired when its time runs out
    Given credentials last 3 seconds
    When I get credentials for role "readonly"
    Then the card shows "Expired" within 8 seconds
