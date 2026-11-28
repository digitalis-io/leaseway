# Sign-in and sign-out over HTTP, against a fake Vault that speaks the real
# API, so the Vault client is exercised too. Each scenario starts its own
# Vault and its own Leaseway on random local ports, shares nothing and runs in
# parallel; the servers are stopped in the After hook.
# The invalid-input outline targets sign-in because it is the only endpoint
# that takes user input at this stage.
Feature: Sign in and out

  Background:
    Given a Vault with the user "alice" and the password "alice-dev-password"
    And Leaseway is running

  Scenario: Valid credentials start a session
    When I sign in as "alice" with the password "alice-dev-password"
    Then Leaseway answers with status 200
    And the response names the user "alice"
    And I am signed in as "alice"

  Scenario: The browser never receives the Vault token
    When I sign in as "alice" with the password "alice-dev-password"
    Then nothing in the response contains the Vault token

  Scenario: The session cookie is hardened
    When I sign in as "alice" with the password "alice-dev-password"
    Then the session cookie is HttpOnly and SameSite Strict
    And the session cookie is not marked Secure

  Scenario: The session cookie is Secure when served over HTTPS
    Given Leaseway serves over HTTPS
    When I sign in as "alice" with the password "alice-dev-password"
    Then the session cookie is marked Secure

  Scenario Outline: Invalid credentials are refused without a session
    When I sign in as "<username>" with the password "<password>"
    Then Leaseway answers with status <status>
    And no session cookie is set
    And I am not signed in

    Examples:
      | username | password | status |
      | alice    | wrong    | 401    |
      | nobody   | whatever | 401    |
      | alice    |          | 400    |
      |          | whatever | 400    |

  Scenario: A malformed request is refused
    When I send a sign-in request with the body "not json"
    Then Leaseway answers with status 400
    And no session cookie is set

  Scenario: A very large request is refused
    When I send a sign-in request with a 100 KB password
    Then Leaseway answers with status 413
    And no session cookie is set

  Scenario: A request without the CSRF header is refused
    When I sign in as "alice" with the password "alice-dev-password" without the CSRF header
    Then Leaseway answers with status 403
    And no session cookie is set

  Scenario: An unreachable Vault gives a clear error
    Given the Vault is down
    When I sign in as "alice" with the password "alice-dev-password"
    Then Leaseway answers with status 502
    And the error says "Could not reach OpenBao or Vault."
    And no session cookie is set

  Scenario: Signing out ends the session and revokes the token
    Given I am signed in as "alice"
    When I sign out
    Then Leaseway answers with status 204
    And I am not signed in
    And the Vault has revoked the latest token

  Scenario: Signing out without the CSRF header does nothing
    Given I am signed in as "alice"
    When I sign out without the CSRF header
    Then Leaseway answers with status 403
    And I am signed in as "alice"
    And the Vault has not revoked any token

  Scenario: Signing out when not signed in is harmless
    When I sign out
    Then Leaseway answers with status 204

  Scenario: Signing in again replaces the old session
    Given I am signed in as "alice"
    When I sign in again as "alice" with the password "alice-dev-password"
    Then the previous session is no longer valid
    And I am signed in as "alice"
    And the Vault has revoked the first token

  Scenario: A made-up session cookie is refused
    When I present the session cookie "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    Then I am not signed in
