# Kubernetes consoles. The mock backend has a Kubernetes mount "kubernetes"
# whose role "viewer" allows the namespaces dev and staging and whose role
# "dev-only" allows only dev. It does not know the API server, so the page
# asks, and offers only the Kubernetes cluster "prod-k8s".
# Each scenario has its own session and runs in parallel; sign-in registers a
# sign-out in the cleanup hook, which also ends consoles and credentials.
Feature: Kubernetes console

  Background:
    Given I am signed in as "alice"

  Scenario: A Kubernetes mount is labelled and asks for a namespace
    Then the mount "kubernetes" is shown as Kubernetes
    And the role "viewer" on the mount "kubernetes" asks for a namespace

  Scenario: A token is issued for the chosen namespace
    When I get a Kubernetes token for the role "viewer" in the namespace "staging"
    Then a credential card shows the role "viewer"
    And the credential card shows the namespace "staging"
    And the credential shows that its API server is not known

  Scenario: A role with one namespace needs none typed
    When I get a Kubernetes token for the role "dev-only" in the namespace ""
    Then the credential card shows the namespace "dev"

  Scenario: The address form offers only Kubernetes clusters
    Given I have a Kubernetes token for the role "viewer" in the namespace "dev"
    When I open a console
    Then the cluster list offers "prod-k8s"
    And the cluster list does not offer "prod-cassandra"
    And the address form offers no TLS or client certificate choice

  Scenario: A Kubernetes cluster opens a shell in the namespace
    Given I have a Kubernetes token for the role "viewer" in the namespace "dev"
    When I open a console
    And I choose the cluster "prod-k8s"
    And I connect to the chosen cluster
    Then the console shows "shell with kubectl and k9s"
    And the credential is shown as "Kubernetes"
    And the credential shows the address "prod-k8s · 10.0.0.20:6443 (TLS)"
    When I type the command "kubectl get pods"
    Then the console shows "No resources found in dev namespace."

  Scenario: A typed API server address is used
    Given I have a Kubernetes token for the role "viewer" in the namespace "dev"
    When I open a console
    And I enter the database address "api.k8s.internal" port "6443"
    Then the console shows "shell with kubectl and k9s"
    And the credential shows the address "api.k8s.internal:6443 (TLS)"

  Scenario: Closing the console revokes the token
    Given I have a Kubernetes token for the role "viewer" in the namespace "dev"
    When I open a console
    And I choose the cluster "prod-k8s"
    And I connect to the chosen cluster
    And the console shows "dev $"
    And I close the console
    Then the backend has revoked that lease

  Scenario Outline: Namespace problems are explained
    When I get a Kubernetes token for the role "viewer" in the namespace "<namespace>"
    Then I see the message "<message>"
    And no credential card is shown

    Examples:
      | namespace | message                                                                                            |
      | Bad_NS    | Namespaces use lower-case letters, digits and - only.                                              |
      | prod      | Vault refused: kubernetes_namespace 'prod' is not present in role's allowed_kubernetes_namespaces or does not match role's label selector allowed_kubernetes_namespace_selector. |
      |           | Vault refused: error verifying namespace: 'kubernetes_namespace' is required unless the OpenBao role has a single namespace specified.                                       |
