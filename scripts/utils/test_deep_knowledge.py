"""Test the deep knowledge learner with today's lessons"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from deep_knowledge import DeepKnowledgeLearner

dk = DeepKnowledgeLearner()

# Teach what Yoosuf taught today
lessons = [
    'Document metadata author names in Word docs are not PII and should not be reported',
    'Google Maps API keys are not accepted as vulnerabilities because Google issues refunds',
    'User enumeration alone without exploitation proof gets rejected on most programs',
    'If a document says Confidential but is publicly accessible that is a contradiction and valid finding',
    'One strong finding is better than three weak padded findings in a report',
    'Always verify findings with your own eyes before reporting',
]

print("=" * 60)
print("  TEACHING THE AGENT")
print("=" * 60)

for lesson in lessons:
    print(f'\nTeaching: "{lesson[:60]}..."')
    result = dk.teach(lesson)
    topic = result.get('topic', '?')
    rules_count = len(result.get('rules', []))
    examples = len(result.get('examples', []))
    print(f'  Topic: {topic}')
    print(f'  Rules expanded: {rules_count}')
    print(f'  Examples: {examples}')
    # Show first 3 rules
    for r in result.get('rules', [])[:3]:
        print(f'    > {r[:80]}')

# Test should_report
print("\n" + "=" * 60)
print("  TESTING: SHOULD I REPORT THIS?")
print("=" * 60)

tests = [
    ('pii', 'Found author name Karen Barnett in Word document metadata'),
    ('api_key_exposure', 'Found AWS secret key AKIAIOSFODNN7EXAMPLE in JavaScript'),
    ('information_disclosure', 'Document marked Marriott Confidential accessible without login'),
    ('rate_limiting', 'No rate limit on login page 10 requests all returned 200'),
    ('api_key_exposure', 'Found Google Maps API key AIzaSy in client JavaScript'),
]

for finding_type, details in tests:
    result = dk.should_report(finding_type, details)
    report = result.get('should_report', '?')
    conf = result.get('confidence', 0)
    reason = result.get('reasoning', '')[:100]
    print(f'\n  Finding: {details[:60]}')
    print(f'  Report? {report} (confidence: {conf}%)')
    print(f'  Reason: {reason}')

# Stats
stats = dk.get_stats()
print("\n" + "=" * 60)
print("  KNOWLEDGE BASE STATS")
print("=" * 60)
print(f"  Entries: {stats.get('total_entries', 0)}")
print(f"  Learned rules: {stats.get('total_learned_rules', 0)}")
print(f"  Built-in rules: {stats.get('builtin_rules_available', 0)}")
print(f"  Topics: {stats.get('unique_topics', 0)}")
print(f"  TOTAL KNOWLEDGE: {stats.get('total_learned_rules', 0) + stats.get('builtin_rules_available', 0)} rules")
