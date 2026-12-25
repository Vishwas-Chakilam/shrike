---
name: test-design
description: Choosing few, telling test cases with boundaries, input classes and negative cases
agents: [functional, api, quality]
---
- Split each input into classes that the code should treat alike: valid, empty, missing, wrong type, too long, unknown value.
  One case per class is enough. A second case from the same class needs a reason.
- For every limit, test the last accepted value and the first refused one. "At least 50" means 49.99 and 50, not 10 and 100.
- Vary one thing per negative case. A request that is wrong in two ways does not show which rule refused it.
- Expect a precise outcome. Accepting any status below 500 proves almost nothing, and accepting 200 for bad input hides the
  defect the case exists to find.
- Cover state as well as input: the same request twice, an item that does not exist, one already finished or deleted.
- Look for rules that meet: a discount together with a minimum order, a filter together with paging.
- Leave out a case when the material does not say what is correct. A guessed expectation produces a false finding.
