# The browser console over WebSocket. A small shell script stands in for cqlai
# and reports how it was started, so no database is needed; the pseudo-terminal,
# tickets, origin check and cleanup are the real thing. Each scenario has its
# own Vault, Leaseway and temporary directory on random ports and runs in
# parallel; the connection, servers and directory are removed in the After hook.
# Every way a console can end must also give the credential back, so the
# ending scenarios each check the program stopped and the credential is gone.
Feature: Console

  Background:
    Given a Vault with the user "alice" and the password "alice-dev-password"
    And Leaseway is running
    And the Vault has the secret mounts "database:database"
    And the database mount "database" has the roles "readonly, writer"

  Scenario: A console starts with the user's credentials and no password on the command line
    Given I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    When I open the console
    Then the console is open
    And the console prints "USER=v_userpass_alice_readonly"
    And the console prints "HOST=db.example PORT=9042 PASSLEN=11"
    And the console prints "ARGS=[]"
    And the console never prints "-secret"

  Scenario: Typed input reaches the program
    Given I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    And I open the console
    When I type the line "hello"
    Then the console prints "ran: hello"

  Scenario: The terminal can be resized
    Given I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    And I open the console
    When I resize the terminal to 100 columns and 30 rows
    And I type the line "size"
    Then the console prints "30 100"

  Scenario: A ticket works once
    Given I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    And I open the console
    And I close the console
    When I open the console
    Then the console is refused with status 404

  Scenario: A ticket expires
    Given console tickets last 100 milliseconds
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    When I wait 300 milliseconds
    And I open the console
    Then the console is refused with status 404

  Scenario: A ticket does not work for another session
    Given the Vault has the user "bob" with the password "bob-pass" on "userpass"
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    When another browser signs in as "bob" with the password "bob-pass"
    And I open the console
    Then the console is refused with status 404

  Scenario Outline: A page on another site cannot open a console
    Given I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    When I open the console from the origin "<origin>"
    Then the console is refused with status 403
    And my credential is still listed

    Examples:
      | origin                     |
      | https://evil.example.com   |
      | http://127.0.0.1:1         |

  Scenario: A connection with no origin is refused
    Given I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    When I open the console without an origin
    Then the console is refused with status 403

  Scenario: A connection without a session is refused
    Given I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    When I open the console without signing in
    Then the console is refused with status 401

  Scenario: A made-up ticket is refused
    Given I am signed in as "alice"
    When I open the console with the ticket "not-a-ticket"
    Then the console is refused with status 404

  Scenario: Closing the console stops the program and gives the credential back
    Given I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    And I open the console
    And the console prints "PID="
    When I close the console
    Then the console program has stopped
    And my credential is gone and revoked

  Scenario: Leaving the program from inside ends the console and gives the credential back
    Given I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    And I open the console
    And the console prints "PID="
    When I type the line "exit"
    Then the console connection ends
    And the console program has stopped
    And my credential is gone and revoked

  Scenario: Signing out ends the console
    Given I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    And I open the console
    And the console prints "PID="
    When I sign out
    Then the console connection ends
    And the console program has stopped

  Scenario: Revoking the credential ends the console
    Given I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    And I open the console
    And the console prints "PID="
    When I revoke the credential I was just given
    Then the console connection ends
    And the console program has stopped

  Scenario: The console ends when the credential expires
    Given the Vault issues credentials that last 1 second
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    And I open the console
    And the console prints "PID="
    Then the console connection ends
    And the console program has stopped

  Scenario: A credential has one console at a time
    Given I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    And I open the console
    When I ask for a console on my credential
    Then Leaseway answers with status 429

  Scenario: A session has a limited number of consoles
    Given Leaseway allows 1 console per session
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    And I open the console
    When I request credentials for the role "writer" on the mount "database"
    And I ask for a console on my credential
    Then Leaseway answers with status 429

  Scenario: A console that cannot start leaves the credential alone
    Given the console program is missing
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And I have a console ticket
    When I open the console
    Then the console connection ends
    And my credential is still listed

  Scenario: Asking for a console needs the CSRF header
    Given I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential without the CSRF header
    Then Leaseway answers with status 403

  Scenario: Another user cannot ask for a console on my credential
    Given the Vault has the user "bob" with the password "bob-pass" on "userpass"
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When another browser signs in as "bob" with the password "bob-pass"
    And I ask for a console on my credential
    Then Leaseway answers with status 404

  Scenario Outline: Asking for a console needs a session and a real credential
    Given <setup>
    When I ask for a console on the credential "<id>"
    Then Leaseway answers with status <status>

    Examples:
      | setup                       | id      | status |
      | I am signed in as "alice"   | no-such | 404    |
      | I sign out                  | any     | 401    |
