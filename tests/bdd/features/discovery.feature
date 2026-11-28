# Finding database mounts and their roles. A fake Vault answers with the
# signed-in user's token, and the scenarios check that token is the one used:
# the browser never supplies it. Read-only on both sides, so no teardown is
# needed; each scenario has its own Vault and Leaseway and runs in parallel.
# A refusal is a 403 with a plain message, because the page falls back to
# typing the name when the server will not list it.
Feature: Mount and role discovery

  Background:
    Given a Vault with the user "alice" and the password "alice-dev-password"
    And Leaseway is running
    And the Vault has the secret mounts "database:database, team/db:database, kv:kv, cubbyhole:cubbyhole, sys:system"
    And the database mount "database" has the roles "writer, readonly"
    And the database mount "team/db" has the roles ""

  Scenario: Only database mounts are listed
    Given I am signed in as "alice"
    When I list the mounts
    Then Leaseway answers with status 200
    And the mounts listed are "database, team/db"
    And the Vault was asked with the token from my sign-in

  Scenario: Roles are listed in order
    Given I am signed in as "alice"
    When I list the roles of the mount "database"
    Then Leaseway answers with status 200
    And the roles listed are "readonly, writer"
    And the Vault was asked with the token from my sign-in

  Scenario: A mount with no roles gives an empty list
    Given I am signed in as "alice"
    When I list the roles of the mount "team/db"
    Then Leaseway answers with status 200
    And the roles listed are ""

  Scenario: A mount the server does not know is not found
    Given I am signed in as "alice"
    When I list the roles of the mount "nowhere"
    Then Leaseway answers with status 404

  Scenario: Refused mount listing is reported so the page can ask for typing
    Given I am signed in as "alice"
    And the Vault does not allow my token to list mounts
    When I list the mounts
    Then Leaseway answers with status 403
    And the error says "Your account is not allowed to list database mounts." for the listing

  Scenario: Refused role listing is reported so the page can ask for typing
    Given I am signed in as "alice"
    And the Vault does not allow my token to list the roles of "database"
    When I list the roles of the mount "database"
    Then Leaseway answers with status 403
    And the error says "Your account is not allowed to list the roles of database." for the listing

  Scenario Outline: Unsafe mount names never reach the Vault
    Given I am signed in as "alice"
    When I list the roles of the mount "<mount>"
    Then Leaseway answers with status <status>

    Examples:
      | mount      | status |
      | a/../sys   | 400    |
      | a b        | 400    |
      | db?list=no | 400    |
      # The router itself rewrites a bare dot-dot path and redirects.
      | ..         | 307    |

  Scenario Outline: Listing needs a session
    When I <request>
    Then Leaseway answers with status 401

    Examples:
      | request                              |
      | list the mounts                      |
      | list the roles of the mount "database" |

  Scenario: An unreachable Vault gives a clear error
    Given I am signed in as "alice"
    And the Vault is down
    When I list the mounts
    Then Leaseway answers with status 502
