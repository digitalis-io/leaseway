//go:build bdd

package bdd_test

import (
	"testing"

	"github.com/cucumber/godog"
)

func InitializeScenario(sc *godog.ScenarioContext) {
	initConfigSteps(sc)
	initHealthSteps(sc)
	initRedactionSteps(sc)
	initSessionSteps(sc)
	initLoginSteps(sc)
}

func TestFeatures(t *testing.T) {
	suite := godog.TestSuite{
		ScenarioInitializer: InitializeScenario,
		Options: &godog.Options{
			Format:      "pretty",
			Paths:       []string{"features"},
			TestingT:    t,
			Strict:      true,
			Concurrency: 4,
		},
	}
	if suite.Run() != 0 {
		t.Fatal("feature run failed")
	}
}
