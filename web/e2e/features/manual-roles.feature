# When the server will not list mounts or roles for an account, the page asks
# for them to be typed. The mock has a mount called "locked" that hides its
# role list but still hands out credentials for the role "reports", and an
# account called "nolist" that may not list mounts at all.
# Each scenario has its own session and runs in parallel; sign-in registers a
# sign-out in the cleanup hook, which also revokes what was issued.
# The outline covers the checks the page makes before sending anything, since
# a typo should not cost a round trip.
Feature: Typing a role when it cannot be listed

  Scenario: A mount that hides its roles asks for the role
    Given I am signed in as "alice"
    Then the roles of the mount "locked" cannot be listed
    When I type the role "reports" for the mount "locked"
    Then a credential card shows the role "reports"

  Scenario: An account that cannot list mounts types the mount and the role
    Given I am signed in as "nolist"
    Then the page asks for the mount and role to be typed
    When I type the mount "database" and the role "readonly"
    Then a credential card shows the role "readonly"

  Scenario: A role the server does not know gives a clear error
    Given I am signed in as "alice"
    When I type the role "nothing-like-it" for the mount "locked"
    Then I see the message "Unknown role."
    And no credential card is shown

  Scenario Outline: A mistyped role is caught before anything is sent
    Given I am signed in as "alice"
    When I type the role "<role>" for the mount "locked"
    Then the form shows "<message>"
    And no credential card is shown

    Examples:
      | role     | message                                                |
      |          | Enter a role name.                                     |
      | a/b      | Role names use letters, digits and . _ @ : + - only.   |
      | has space | Role names use letters, digits and . _ @ : + - only.  |

  Scenario Outline: A mistyped mount is caught before anything is sent
    Given I am signed in as "nolist"
    When I type the mount "<mount>" and the role "readonly"
    Then the form shows "Enter the mount path, for example database."
    And no credential card is shown

    Examples:
      | mount    |
      | a b      |
      | ../sys   |
      |          |
