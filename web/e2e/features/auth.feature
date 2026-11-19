# Sign-in and sign-out. Every scenario gets its own browser context and so its
# own session; nothing is shared and scenarios may run in parallel.
# Sign-in creates a backend session, so the sign-in step registers a sign-out
# in the cleanup hook. Invalid attempts create no session and need none.
# Empty fields are checked in the browser, wrong credentials by the backend;
# the outline covers both because they show different messages.
Feature: Sign in

  Background:
    Given the sign-in page is open

  Scenario: Valid credentials show the available roles
    When I sign in as "alice" with password "alice-dev-password"
    Then the header shows the user "alice"
    And the role "readonly" is listed

  Scenario Outline: Invalid credentials are refused
    When I try to sign in as "<username>" with password "<password>"
    Then the sign-in page shows "<message>"
    And I am not signed in

    Examples:
      | username | password | message                         |
      | alice    | wrong    | Wrong username or password.     |
      | nobody   | whatever | Wrong username or password.     |
      |          |          | Enter your username and password. |
      | alice    |          | Enter your username and password. |

  Scenario: The session survives a reload
    Given I am signed in as "alice"
    When I reload the page
    Then the header shows the user "alice"

  Scenario: Signing out returns to the sign-in page
    Given I am signed in as "alice"
    When I sign out
    Then I am not signed in
    And reloading the page still shows the sign-in page
