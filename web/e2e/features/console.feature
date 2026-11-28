# Browser consoles. Each scenario has its own session and runs in parallel.
# Consoles and leases live in the backend session; signing out in the cleanup
# hook ends anything left open.
# One console per credential: the second-console case checks the Open button,
# the only guard the page itself has.
Feature: Console

  Background:
    Given I am signed in as "alice"

  Scenario: A console runs a query as the generated user
    Given I have credentials for role "readonly"
    When I open a console
    Then the console prompt appears
    When I type the command "SELECT release_version FROM system.local;"
    Then the console shows "5.0.9"

  Scenario: Closing a console revokes its credential
    Given I have credentials for role "readonly"
    And I have a console open
    When I close the console
    Then no credential card is shown
    And the backend has revoked that lease

  Scenario: Leaving the console from inside ends it and removes the credential
    Given I have credentials for role "readonly"
    And I have a console open
    When I type the command "exit"
    Then the console tab is marked as ended
    And no credential card is shown

  Scenario: A credential with a console open cannot open a second one
    Given I have credentials for role "readonly"
    And I have a console open
    Then opening another console is not possible

  Scenario: A warning appears shortly before the credential expires
    Given credentials last 20 seconds
    And I have credentials for role "readonly"
    When I open a console
    Then the expiry banner says the credentials expire soon
