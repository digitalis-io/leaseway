# The health endpoint is read-only and stateless. Scenarios may run in
# parallel. Each one serves the handler from its own in-process server.
Feature: Health endpoint

  Scenario: Health check succeeds
    When I request "GET" "/healthz"
    Then the response status is 200

  Scenario Outline: Unsupported requests are not served
    When I request "<method>" "<path>"
    Then the response status is <status>

    Examples:
      | method | path     | status |
      | POST   | /healthz | 405    |
      | GET    | /nothing | 404    |
