# Secrets must never reach output. Read-only, parallel-safe.
# The outline covers every rendering path because a single missed verb or
# encoder would leak the value.
Feature: Secret redaction

  Scenario Outline: A secret is redacted in every output
    Given a secret "hunter2"
    When I render it with <rendering>
    Then the output does not contain "hunter2"
    And the output contains "[redacted]"

    Examples:
      | rendering         |
      | %v                |
      | %+v               |
      | %#v               |
      | %s                |
      | %q                |
      | %x                |
      | JSON              |
      | the logger        |
      | a struct in JSON  |
      | a struct with %+v |

  Scenario: The real value is available only by explicit request
    Given a secret "hunter2"
    Then revealing it returns "hunter2"
