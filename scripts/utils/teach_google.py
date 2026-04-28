import sys
sys.path.insert(0, '.')
from deep_knowledge import DeepKnowledgeLearner

dk = DeepKnowledgeLearner()

result = dk.teach(
    'Google Maps API keys are NEVER reportable on ANY program because Google issues refunds '
    'for fraudulent usage. Marriott analyst said: Google allows developers to restrict usage '
    'of keys and Google confirmed refunds are issued. This is an industry-wide rule not just '
    'Marriott. Do NOT report Google Maps API key exposure. It will always be closed as informative.'
)

topic = result.get('topic', '?')
rules = len(result.get('rules', []))
print(f'Taught: Google Maps keys rule')
print(f'Topic: {topic} | Rules: {rules}')

# Test
r1 = dk.should_report('api_key_exposure', 'Found Google Maps API key AIzaSy in client JavaScript')
print(f'\nGoogle Maps key: report={r1.get("should_report")} confidence={r1.get("confidence")}')

r2 = dk.should_report('api_key_exposure', 'Found AWS secret key AKIA in JavaScript')  
print(f'AWS secret key: report={r2.get("should_report")} confidence={r2.get("confidence")}')

r3 = dk.should_report('api_key_exposure', 'Found Stripe secret key sk_live in JavaScript')
print(f'Stripe secret: report={r3.get("should_report")} confidence={r3.get("confidence")}')

stats = dk.get_stats()
print(f'\nTotal knowledge: {stats.get("total_learned_rules", 0) + stats.get("builtin_rules_available", 0)} rules')
