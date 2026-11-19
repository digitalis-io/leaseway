# Serving the built web app from the binary. A small in-memory set of files
# stands in for the real build. Read-only and stateless: each scenario has its
# own server and they may run in parallel.
# The page has no client-side routes, so an unknown path must be a 404 and
# never the index page; the outline covers the ways a request could try to
# reach something that is not part of the app.
Feature: Web app files

  Scenario: The page is served at the root and is never cached
    Given the app files are built into the binary
    When I request "GET" "/"
    Then the response status is 200
    And the response header "Content-Type" contains "text/html"
    And the response header "Cache-Control" is "no-cache"
    And the response body contains "Leaseway"

  Scenario Outline: Hashed assets are cached for a long time
    Given the app files are built into the binary
    When I request "GET" "<path>"
    Then the response status is 200
    And the response header "Content-Type" contains "<type>"
    And the response header "Cache-Control" contains "immutable"

    Examples:
      | path                       | type       |
      | /assets/index-abc123.js    | javascript |
      | /assets/font-abc123.woff2  | font/woff2 |

  Scenario Outline: Paths outside the app are not served
    Given the app files are built into the binary
    When I request "GET" "<path>"
    Then the response status is <status>

    Examples:
      | path                    | status |
      | /missing.html           | 404    |
      | /assets/                | 404    |
      | /assets                 | 404    |
      | /api/nothing            | 404    |
      | /%2e%2e/%2e%2e/etc/hosts | 404    |

  Scenario: Files served by the API keep their own answers
    Given the app files are built into the binary
    When I request "GET" "/api/session"
    Then the response status is 401

  Scenario: A binary built without the app says how to add it
    When I request "GET" "/"
    Then the response status is 404
    And the response body contains "go build -tags ui"
