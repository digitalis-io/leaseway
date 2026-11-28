# Housekeeping that does not wait for a request. Sessions and consoles are given
# a few hundred milliseconds so each scenario is quick; the sweep interval is
# set only here, so other features never see the reaper. Everything runs against
# a fake Vault and a stand-in console program, on random ports, and is closed in
# the After hook.
Feature: Reaper

  Background:
    Given a Vault with the user "alice" and the password "alice-dev-password"
    And the Vault has the secret mounts "database:database"
    And the database mount "database" has the roles "readonly"

  Scenario: An abandoned session is ended and its token revoked
    Given sessions idle out after 300 milliseconds and are swept every 100 milliseconds
    And Leaseway is running
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I wait 900 milliseconds
    Then the Vault soon revokes the latest token
    And I am not signed in

  Scenario: An abandoned session takes its open console with it
    Given sessions idle out after 300 milliseconds and are swept every 100 milliseconds
    And Leaseway is running
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    And I open the console
    And the console prints "PID="
    Then the console connection ends
    And the console program has stopped

  Scenario: A session that is in use is left alone
    Given sessions idle out after 500 milliseconds and are swept every 100 milliseconds
    And Leaseway is running
    And I am signed in as "alice"
    When I keep using the session for 1500 milliseconds
    Then I am still signed in
    And the Vault has not revoked any token

  Scenario: A console nobody types in is closed and its credential given back
    Given consoles close after 400 milliseconds without typing
    And Leaseway is running
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    And I open the console
    And the console prints "PID="
    Then the console connection ends
    And the console program has stopped
    And my credential is gone and revoked

  Scenario: Typing keeps a console open
    Given consoles close after 600 milliseconds without typing
    And Leaseway is running
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    And I open the console
    And the console prints "PID="
    When I type the line "one"
    And I wait 350 milliseconds
    And I type the line "two"
    And I wait 350 milliseconds
    And I type the line "three"
    Then the console prints "ran: three"
    And my credential is still listed
