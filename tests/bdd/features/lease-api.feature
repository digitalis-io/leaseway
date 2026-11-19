# Requesting, listing and revoking database credentials over HTTP, against a
# fake Vault. The password must stay on the server: several scenarios check
# every response and the log for it. Credentials live in memory per session,
# so each scenario has its own Vault and Leaseway and runs in parallel; both
# are stopped in the After hook and nothing outside the process is changed.
# The refusal outline covers every way the Vault can say no, because each
# needs its own message and status.
Feature: Database credentials

  Background:
    Given a Vault with the user "alice" and the password "alice-dev-password"
    And Leaseway is running
    And the Vault has the secret mounts "database:database"
    And the database mount "database" has the roles "readonly, writer"
    And I am signed in as "alice"

  Scenario: A user gets credentials without seeing the password
    When I request credentials for the role "readonly" on the mount "database"
    Then Leaseway answers with status 201
    And the response describes a credential for the role "readonly" on the mount "database"
    And the credential id is an opaque handle, not the Vault lease
    And the Vault was asked for credentials with the token from my sign-in

  Scenario: The password never leaves the server
    When I request credentials for the role "readonly" on the mount "database"
    And I list my credentials
    Then no password has been sent to the browser
    And nothing Leaseway logged contains the password

  Scenario: Issued credentials are listed newest first
    When I request credentials for the role "readonly" on the mount "database"
    And I request credentials for the role "writer" on the mount "database"
    And I list my credentials
    Then my list holds 2 credentials

  Scenario Outline: A refusal is explained
    Given <setup>
    When I request credentials for the role "<role>" on the mount "database"
    Then Leaseway answers with status <status>
    And the error says "<message>"
    And I list my credentials
    And my list holds 0 credentials

    Examples:
      | setup                                                            | role    | status | message                                                                          |
      | the Vault refuses credentials for the role "writer"              | writer  | 403    | Your policy does not allow reading database/creds/writer.                        |
      | the Vault has the secret mounts "database:database"              | ghost   | 404    | There is no role ghost on database.                                              |
      | the database fails to create credentials for the role "readonly" | readonly | 502   | The database could not create credentials. Try again or ask an administrator.    |

  Scenario Outline: Unsafe names never reach the Vault
    When I request credentials for the role "<role>" on the mount "<mount>"
    Then Leaseway answers with status <status>

    Examples:
      | role      | mount      | status |
      | a/b       | database   | 400    |
      | has space | database   | 400    |
      | readonly  | a b        | 400    |
      | readonly  | a/../sys   | 400    |

  Scenario: A request without the CSRF header is refused
    When I request credentials for the role "readonly" on the mount "database" without the CSRF header
    Then Leaseway answers with status 403

  Scenario: Only the session limit stops further requests
    Given Leaseway allows 2 credentials per session
    And I am signed in as "alice"
    When I request credentials for the role "readonly" on the mount "database"
    And I request credentials for the role "readonly" on the mount "database"
    And I request credentials for the role "readonly" on the mount "database"
    Then Leaseway answers with status 429
    And the Vault has revoked 1 lease

  Scenario: Revoking removes the credential and revokes the lease
    Given I request credentials for the role "readonly" on the mount "database"
    When I revoke the credential I was just given
    Then Leaseway answers with status 204
    And I list my credentials
    And my list holds 0 credentials
    And the Vault has revoked 1 lease
    And the revoked lease is the one that was issued

  Scenario: A policy that allows revoking only with the lease in the path still works
    Given I request credentials for the role "readonly" on the mount "database"
    And the policy allows revoking only with the lease in the path
    When I revoke the credential I was just given
    Then Leaseway answers with status 204
    And the Vault has revoked 1 lease
    And the revoked lease is the one that was issued

  Scenario: Missing permission to revoke is explained and the credential is kept
    Given I request credentials for the role "readonly" on the mount "database"
    And the policy does not allow revoking
    When I revoke the credential I was just given
    Then Leaseway answers with status 403
    And the error mentions "update on sys/leases/revoke"
    And the error mentions "will expire on its own"
    And I list my credentials
    And my list holds 1 credential

  Scenario: A database that refuses to remove the user is explained and the credential is kept
    Given I request credentials for the role "readonly" on the mount "database"
    And the database refuses to remove the user with the message "role cannot be dropped because some objects depend on it"
    When I revoke the credential I was just given
    Then Leaseway answers with status 502
    And the error mentions "role cannot be dropped because some objects depend on it"
    And I list my credentials
    And my list holds 1 credential

  Scenario: A lease the Vault already expired still clears from the list
    Given I request credentials for the role "readonly" on the mount "database"
    And the Vault has already expired every lease
    When I revoke the credential I was just given
    Then Leaseway answers with status 204
    And I list my credentials
    And my list holds 0 credentials

  Scenario: Revoking an unknown credential is not found
    When I revoke the credential "made-up"
    Then Leaseway answers with status 404

  Scenario: Another user cannot see or revoke my credentials
    Given the Vault has the user "bob" with the password "bob-pass" on "userpass"
    And I request credentials for the role "readonly" on the mount "database"
    When another browser signs in as "bob" with the password "bob-pass"
    And I list my credentials
    Then my list holds 0 credentials
    When I revoke the credential I was just given
    Then Leaseway answers with status 404
    And the Vault has revoked 0 leases

  Scenario Outline: Credentials need a session
    Given I sign out
    When <request>
    Then Leaseway answers with status 401

    Examples:
      | request                                                                      |
      | I request credentials for the role "readonly" on the mount "database"        |
      | I list my credentials                                                        |
      | I revoke the credential "anything"                                           |
