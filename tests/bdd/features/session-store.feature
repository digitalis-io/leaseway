# The in-memory session store. A fake clock drives every scenario, so there is
# no real waiting. Nothing is persisted outside the process and each scenario
# builds its own store, so no teardown is needed and scenarios run in parallel.
# An expired session is refused but kept until it is reaped, so the code that
# revokes its leases can still find it; the reap scenarios check that.
Feature: Session store

  Background:
    Given a session store with an idle timeout of 30 minutes and a maximum lifetime of 8 hours

  Scenario: A new session can be used
    When "alice" signs in with a token that never expires
    Then the session is accepted
    And the session belongs to "alice"

  Scenario: The token is not exposed when a session is printed
    When "alice" signs in with a token that never expires
    Then printing the session does not show the token
    And the token can still be revealed on request

  Scenario Outline: Unknown session IDs are refused
    When I look up the session "<id>"
    Then the session is refused

    Examples:
      | id                                          |
      | not-a-real-id                               |
      | AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA |
      |                                             |

  Scenario Outline: The idle timeout ends an unused session
    Given "alice" has signed in with a token that never expires
    When <idle> minutes pass
    Then the session is <outcome>

    Examples:
      | idle | outcome  |
      | 29   | accepted |
      | 30   | refused  |
      | 31   | refused  |

  Scenario: Using a session keeps it alive past the idle timeout
    Given "alice" has signed in with a token that never expires
    When 20 minutes pass
    And I use the session
    And 20 minutes pass
    Then the session is accepted

  Scenario: The maximum lifetime ends a session that is in constant use
    Given "alice" has signed in with a token that never expires
    When I use the session every 10 minutes for 8 hours
    Then the session is refused

  Scenario Outline: The Vault token lifetime ends the session
    Given "alice" has signed in with a token valid for <ttl> minutes
    And I use the session every 5 minutes for <elapsed> minutes
    Then the session is <outcome>

    Examples:
      | ttl | elapsed | outcome  |
      | 20  | 15      | accepted |
      | 20  | 20      | refused  |

  Scenario: Renewing the token extends the session
    Given "alice" has signed in with a token valid for 20 minutes
    When I use the session every 5 minutes for 15 minutes
    And the token is renewed for 60 minutes
    And I use the session every 5 minutes for 30 minutes
    Then the session is accepted

  Scenario: An expired session cannot be renewed
    Given "alice" has signed in with a token valid for 20 minutes
    When 25 minutes pass
    Then renewing the token is refused

  Scenario: A deleted session is refused
    Given "alice" has signed in with a token that never expires
    When the session is deleted
    Then the session is refused

  Scenario: Reaping returns expired sessions and keeps live ones
    Given "alice" has signed in with a token that never expires
    And 25 minutes pass
    And "bob" has signed in with a token that never expires
    When 10 minutes pass
    And the store is reaped
    Then the reaped sessions are "alice"
    And the store holds 1 session

  Scenario: An expired session stays until it is reaped
    Given "alice" has signed in with a token that never expires
    When 31 minutes pass
    Then the session is refused
    And the store holds 1 session
