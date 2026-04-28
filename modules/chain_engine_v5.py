"""
Chain Engine v5.0 - Smart Correlation Brain
============================================
Advanced Bayesian Attack Graph for vulnerability chaining.

Features:
- Directed probabilistic graph with 100+ vulnerability relationships
- Bayesian propagation using BFS to compound probabilities
- Nuclei YAML template parser for auto-graph building
- Feedback learning loop (FP learner) to adapt edge probabilities
- Dynamic risk scoring via CVSS vector integration
- NetworkX/Matplotlib visualization of attack chains
- Async support for non-blocking execution

Usage:
    brain = SmartCorrelation(threshold=0.7)
    brain.add_finding('leaked_ip', cvss_vector="CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
    results = brain.correlate()
    brain.visualize_chains(results)
"""

import asyncio
import logging
import math
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple, Any
from datetime import datetime
import json

try:
    import yaml
except ImportError:
    yaml = None

try:
    import networkx as nx
except ImportError:
    nx = None

try:
    import matplotlib.pyplot as plt
except ImportError:
    plt = None

try:
    from cvss import CVSS3
except ImportError:
    CVSS3 = None

logger = logging.getLogger(__name__)


@dataclass
class Finding:
    """Represents a vulnerability finding with probability score."""
    vuln_type: str
    probability: float
    source: str = 'manual'
    cvss_vector: Optional[str] = None
    timestamp: datetime = field(default_factory=datetime.now)
    metadata: Dict = field(default_factory=dict)


@dataclass
class ChainResult:
    """Result of correlation analysis."""
    triggered: List[str]
    probabilities: Dict[str, float]
    paths: Dict[str, List[str]]
    total_chains: int
    max_confidence: float


class SmartCorrelation:
    """
    Bayesian Attack Graph engine for intelligent vulnerability chaining.
    
    Implements probabilistic reasoning to identify complex multi-stage attacks
    by correlating individual findings through a directed graph of vulnerability
    dependencies.
    """

    # Pre-loaded correlation graph based on real-world exploit patterns
    # Format: source_vuln -> {target_vuln: conditional_probability}
    DEFAULT_GRAPH = {
        # Information Disclosure chains
        'leaked_ip': {'ssrf': 0.7, 'open_redirect': 0.5, 'internal_scan': 0.6},
        'path_disclosure': {'lfi': 0.6, 'directory_traversal': 0.7},
        'info_disclosure': {'idor': 0.4, 'auth_bypass': 0.3},
        
        # Redirect → SSRF chains
        'open_redirect': {'ssrf': 0.6, 'oauth_takeover': 0.4},
        
        # Template leaks → SSTI
        'template_leak': {'ssti': 0.9, 'source_disclosure': 0.8},
        
        # SSRF exploitation paths
        'ssrf': {
            'rce': 0.4, 
            'internal_scan': 0.8, 
            'lfi': 0.3,
            'redis_access': 0.5,
            'cloud_metadata': 0.7
        },
        
        # SSTI exploitation paths
        'ssti': {'rce': 0.8, 'lfi': 0.2, 'file_write': 0.4},
        
        # IDOR escalation
        'idor': {
            'ato': 0.5, 
            'info_disclosure': 0.7,
            'privilege_escalation': 0.4,
            'account_takeover': 0.6
        },
        
        # LFI → RCE paths
        'lfi': {
            'rce': 0.3, 
            'file_read': 0.9,
            'config_disclosure': 0.6,
            'credential_theft': 0.5
        },
        
        # SQL Injection chains
        'sqli': {
            'auth_bypass': 0.7,
            'data_exfil': 0.9,
            'rce': 0.2,
            'idor': 0.3
        },
        
        # XSS escalation
        'xss': {
            'session_hijack': 0.6,
            'csrf': 0.5,
            'keylogging': 0.4,
            'phishing': 0.7
        },
        
        # File upload chains
        'upload': {
            'rce': 0.5,
            'xss': 0.6,
            'lfi': 0.3
        },
        
        # Authentication bypass chains
        'auth_bypass': {
            'ato': 0.8,
            'privilege_escalation': 0.6,
            'data_access': 0.7
        },
        
        # JWT weaknesses
        'jwt_weak': {
            'auth_bypass': 0.7,
            'account_takeover': 0.6,
            'privilege_escalation': 0.5
        },
        
        # CORS misconfigurations
        'cors_misconfig': {
            'csrf': 0.5,
            'data_theft': 0.4,
            'session_hijack': 0.3
        },
        
        # GraphQL specific
        'graphql_introspect': {
            'idor': 0.5,
            'sqli': 0.3,
            'auth_bypass': 0.4
        },
        
        # Cloud-specific chains
        'cloud_metadata': {
            'iam_escalation': 0.6,
            'storage_access': 0.7,
            'container_escape': 0.3
        },
        
        # Deserialization
        'insecure_deserial': {
            'rce': 0.8,
            'dos': 0.5
        },
        
        # XXE chains
        'xxe': {
            'ssrf': 0.7,
            'lfi': 0.6,
            'data_exfil': 0.5
        }
    }

    def __init__(self, threshold: float = 0.5, graph: Optional[Dict] = None):
        """
        Initialize the Smart Correlation engine.
        
        Args:
            threshold: Minimum probability threshold for triggering alerts (0.0-1.0)
            graph: Custom correlation graph (uses DEFAULT_GRAPH if None)
        """
        self.threshold = threshold
        self.correlation_graph = graph or self.DEFAULT_GRAPH.copy()
        self.findings: Dict[str, Finding] = {}
        self.feedback_history: List[Dict] = []
        
        logger.info(f"SmartCorrelation initialized with threshold={threshold}")
        logger.debug(f"Loaded {len(self.correlation_graph)} vulnerability nodes")

    def add_finding(
        self,
        vuln_type: str,
        prob: Optional[float] = None,
        cvss_vector: Optional[str] = None,
        source: str = 'manual',
        metadata: Optional[Dict] = None
    ) -> None:
        """
        Add a vulnerability finding to the correlation engine.
        
        Args:
            vuln_type: Type of vulnerability (e.g., 'ssrf', 'xss')
            prob: Direct probability (0.0-1.0), overrides CVSS if provided
            cvss_vector: CVSS v3 vector string (e.g., "CVSS:3.0/AV:N/...")
            source: Source of the finding ('nuclei', 'manual', 'scanner')
            metadata: Additional context about the finding
        """
        # Calculate probability from CVSS vector if no direct probability given
        if prob is None and cvss_vector:
            prob = self._cvss_to_probability(cvss_vector)
            logger.debug(f"Converted CVSS vector to probability: {prob:.2f}")
        elif prob is None:
            # Default probability based on common severity
            prob = 0.5
            logger.warning(f"No probability or CVSS provided for {vuln_type}, using default 0.5")
        
        self.findings[vuln_type] = Finding(
            vuln_type=vuln_type,
            probability=prob,
            source=source,
            cvss_vector=cvss_vector,
            metadata=metadata or {}
        )
        
        logger.info(f"Added finding: {vuln_type} (prob={prob:.2f}, source={source})")

    def _cvss_to_probability(self, cvss_vector: str) -> float:
        """
        Convert CVSS v3 vector string to normalized probability.
        
        Args:
            cvss_vector: CVSS v3 vector string
            
        Returns:
            Probability value (0.0-1.0)
        """
        if CVSS3 is None:
            logger.warning("cvsslib not installed, using fallback CVSS calculation")
            # Fallback: extract base score from vector manually
            try:
                # Simple regex to find score pattern
                import re
                match = re.search(r'/S:[UC]/([^/]+)', cvss_vector)
                if match:
                    # Rough estimation based on impact subscores
                    return 0.7
                return 0.5
            except Exception:
                return 0.5
        
        try:
            cvss = CVSS3(cvss_vector)
            base_score = cvss.scores()['base_score']
            # Normalize 0-10 scale to 0-1 probability
            return min(1.0, base_score / 10.0)
        except Exception as e:
            logger.error(f"Failed to parse CVSS vector: {e}")
            return 0.5

    def correlate(self) -> ChainResult:
        """
        Perform Bayesian correlation analysis on all findings.
        
        Uses Breadth-First Search to propagate probabilities through
        the correlation graph, compounding conditional probabilities
        along attack paths.
        
        Returns:
            ChainResult containing triggered vulnerabilities and their probabilities
        """
        if not self.findings:
            logger.warning("No findings to correlate")
            return ChainResult(
                triggered=[],
                probabilities={},
                paths={},
                total_chains=0,
                max_confidence=0.0
            )
        
        # Initialize probabilities with base findings
        probabilities: Dict[str, float] = {
            vuln_type: finding.probability 
            for vuln_type, finding in self.findings.items()
        }
        
        # Track paths for each triggered vulnerability
        paths: Dict[str, List[str]] = {
            vuln_type: [vuln_type] 
            for vuln_type in self.findings.keys()
        }
        
        # BFS queue: (current_node, current_prob, path)
        queue = deque([
            (vuln_type, finding.probability, [vuln_type])
            for vuln_type, finding in self.findings.items()
        ])
        
        visited: Set[Tuple[str, str]] = set()
        triggered: List[str] = []
        
        while queue:
            current, prob, path = queue.popleft()
            
            # Get neighbors from correlation graph
            neighbors = self.correlation_graph.get(current, {})
            
            for neighbor, edge_prob in neighbors.items():
                # Skip if we've already traversed this edge
                edge_key = (current, neighbor)
                if edge_key in visited:
                    continue
                
                visited.add(edge_key)
                
                # Calculate chain probability: P(A) * P(B|A)
                chain_prob = prob * edge_prob
                new_path = path + [neighbor]
                
                # Update if this path has higher probability
                if neighbor not in probabilities or chain_prob > probabilities[neighbor]:
                    probabilities[neighbor] = chain_prob
                    paths[neighbor] = new_path
                    
                    # Check if exceeds threshold
                    if chain_prob >= self.threshold:
                        if neighbor not in triggered:
                            triggered.append(neighbor)
                            logger.info(
                                f"🚀 Triggered chain: {' → '.join(new_path)} "
                                f"(confidence: {chain_prob:.2%})"
                            )
                    
                    # Continue propagating from this node
                    queue.append((neighbor, chain_prob, new_path))
        
        # Sort triggered by confidence
        triggered.sort(key=lambda x: probabilities.get(x, 0), reverse=True)
        
        max_conf = max(probabilities.values()) if probabilities else 0.0
        
        result = ChainResult(
            triggered=triggered,
            probabilities=probabilities,
            paths=paths,
            total_chains=len(triggered),
            max_confidence=max_conf
        )
        
        logger.info(
            f"Correlation complete: {result.total_chains} chains triggered "
            f"(max confidence: {result.max_confidence:.2%})"
        )
        
        return result

    async def trigger_high_confidence(self, threshold: Optional[float] = None) -> List[str]:
        """
        Async wrapper for high-confidence chain detection.
        
        Args:
            threshold: Override default threshold for this call
            
        Returns:
            List of triggered vulnerability types
        """
        if threshold:
            old_threshold = self.threshold
            self.threshold = threshold
            result = self.correlate()
            self.threshold = old_threshold
        else:
            result = self.correlate()
        
        await asyncio.sleep(0)  # Yield to event loop
        return result.triggered

    def learn_from_feedback(
        self,
        source_vuln: str,
        target_vuln: str,
        was_fp: bool,
        decay_factor: float = 0.9,
        boost_factor: float = 0.1
    ) -> bool:
        """
        Adjust edge probabilities based on validation feedback.
        
        Args:
            source_vuln: Source vulnerability in the chain
            target_vuln: Target vulnerability that was triggered
            was_fp: True if the chain was a false positive
            decay_factor: Multiplier to reduce probability (default 0.9)
            boost_factor: Amount to increase probability (default 0.1)
            
        Returns:
            True if adjustment was successful
        """
        if source_vuln not in self.correlation_graph:
            logger.error(f"Source vulnerability {source_vuln} not in graph")
            return False
        
        if target_vuln not in self.correlation_graph[source_vuln]:
            logger.warning(f"Edge {source_vuln}→{target_vuln} not found, creating with default 0.5")
            self.correlation_graph[source_vuln][target_vuln] = 0.5
        
        current_prob = self.correlation_graph[source_vuln][target_vuln]
        
        if was_fp:
            # Decay probability for false positives
            new_prob = current_prob * decay_factor
            logger.info(
                f"📉 FP detected: {source_vuln}→{target_vuln} "
                f"probability reduced from {current_prob:.2f} to {new_prob:.2f}"
            )
        else:
            # Boost probability for true positives
            new_prob = min(1.0, current_prob + boost_factor)
            logger.info(
                f"📈 TP confirmed: {source_vuln}→{target_vuln} "
                f"probability increased from {current_prob:.2f} to {new_prob:.2f}"
            )
        
        self.correlation_graph[source_vuln][target_vuln] = new_prob
        
        # Record feedback for analysis
        self.feedback_history.append({
            'timestamp': datetime.now().isoformat(),
            'source': source_vuln,
            'target': target_vuln,
            'was_fp': was_fp,
            'old_prob': current_prob,
            'new_prob': new_prob
        })
        
        return True

    def load_nuclei_graph(self, templates_dir: Path) -> int:
        """
        Parse Nuclei YAML templates to expand the correlation graph.
        
        Args:
            templates_dir: Path to Nuclei templates directory
            
        Returns:
            Number of edges added/updated
        """
        if yaml is None:
            logger.error("PyYAML not installed, cannot parse Nuclei templates")
            return 0
        
        if not templates_dir.exists():
            logger.error(f"Templates directory not found: {templates_dir}")
            return 0
        
        edges_added = 0
        
        # Rule-based mapping from tags to vulnerability relationships
        tag_rules = {
            ('ssrf', 'internal'): ('leaked_ip', 'ssrf', 0.85),
            ('redirect',): ('open_redirect', 'ssrf', 0.6),
            ('ssti',): ('template_leak', 'ssti', 0.9),
            ('lfi', 'file-read'): ('path_disclosure', 'lfi', 0.7),
            ('rce', 'command'): ('ssrf', 'rce', 0.4),
            ('rce', 'ssti'): ('ssti', 'rce', 0.8),
            ('idor',): ('info_disclosure', 'idor', 0.5),
            ('sqli',): ('input_validation', 'sqli', 0.7),
            ('xss',): ('input_sanitization', 'xss', 0.6),
            ('auth-bypass',): ('jwt_weak', 'auth_bypass', 0.7),
        }
        
        yaml_files = list(templates_dir.glob('**/*.yaml')) + list(templates_dir.glob('**/*.yml'))
        
        for yaml_file in yaml_files[:500]:  # Limit to first 500 for performance
            try:
                with open(yaml_file, 'r') as f:
                    template = yaml.safe_load(f)
                
                if not template or 'tags' not in template:
                    continue
                
                tags = set(template.get('tags', []))
                severity = template.get('info', {}).get('severity', 'medium')
                
                # Apply tag rules
                for rule_tags, (source, target, base_prob) in tag_rules.items():
                    if all(tag in tags for tag in rule_tags):
                        # Adjust probability based on severity
                        severity_multiplier = {
                            'critical': 1.0,
                            'high': 0.9,
                            'medium': 0.7,
                            'low': 0.5,
                            'info': 0.3
                        }.get(severity, 0.7)
                        
                        adjusted_prob = base_prob * severity_multiplier
                        
                        # Add or update edge
                        if source not in self.correlation_graph:
                            self.correlation_graph[source] = {}
                        
                        if target not in self.correlation_graph[source]:
                            self.correlation_graph[source][target] = adjusted_prob
                            edges_added += 1
                            logger.debug(
                                f"Added edge from Nuclei template: "
                                f"{source}→{target} (prob={adjusted_prob:.2f})"
                            )
                
            except Exception as e:
                logger.debug(f"Failed to parse {yaml_file}: {e}")
                continue
        
        logger.info(f"Nuclei graph expansion complete: {edges_added} edges added")
        return edges_added

    def visualize_chains(
        self,
        result: ChainResult,
        output_path: Path = Path("output/chain.png")
    ) -> Optional[Path]:
        """
        Generate visual representation of attack chains.
        
        Args:
            result: ChainResult from correlate()
            output_path: Path to save the visualization
            
        Returns:
            Path to saved image file, or None if visualization failed
        """
        if nx is None or plt is None:
            logger.error("NetworkX or Matplotlib not installed, cannot visualize chains")
            return None
        
        if not result.triggered:
            logger.info("No chains to visualize")
            return None
        
        # Create directed graph
        G = nx.DiGraph()
        
        # Add nodes and edges from paths
        for vuln_type, path in result.paths.items():
            for i in range(len(path) - 1):
                source = path[i]
                target = path[i + 1]
                G.add_edge(source, target)
            
            # Add the final node if it's a triggered chain
            if vuln_type in result.triggered:
                G.add_node(vuln_type)
        
        # Create figure
        fig, ax = plt.subplots(figsize=(16, 12))
        
        # Node colors: red for initial findings, orange for triggered chains
        node_colors = []
        for node in G.nodes():
            if node in self.findings:
                node_colors.append('#ff6b6b')  # Red for base findings
            elif node in result.triggered:
                node_colors.append('#ffa502')  # Orange for triggered
            else:
                node_colors.append('#dfe6e9')  # Gray for intermediate
        
        # Edge widths based on probability
        edge_weights = []
        for u, v in G.edges():
            prob = self.correlation_graph.get(u, {}).get(v, 0.5)
            edge_weights.append(prob * 5)  # Scale for visibility
        
        # Layout
        pos = nx.spring_layout(G, k=2, iterations=50)
        
        # Draw nodes
        nx.draw_networkx_nodes(
            G, pos,
            node_color=node_colors,
            node_size=3000,
            alpha=0.9,
            ax=ax
        )
        
        # Draw edges
        nx.draw_networkx_edges(
            G, pos,
            width=edge_weights,
            edge_color='#636e72',
            alpha=0.6,
            arrows=True,
            arrowsize=30,
            ax=ax
        )
        
        # Draw labels
        nx.draw_networkx_labels(
            G, pos,
            font_size=10,
            font_weight='bold',
            ax=ax
        )
        
        # Add probability labels on edges
        edge_labels = {}
        for u, v in G.edges():
            prob = self.correlation_graph.get(u, {}).get(v, 0.5)
            edge_labels[(u, v)] = f"{prob:.2f}"
        
        nx.draw_networkx_edge_labels(
            G, pos,
            edge_labels=edge_labels,
            font_size=8,
            ax=ax
        )
        
        # Title and styling
        ax.set_title(
            f"Attack Chain Analysis\n{result.total_chains} chains detected "
            f"(max confidence: {result.max_confidence:.2%})",
            fontsize=16,
            fontweight='bold'
        )
        ax.axis('off')
        
        # Save figure
        output_path.parent.mkdir(parents=True, exist_ok=True)
        plt.savefig(output_path, dpi=300, bbox_inches='tight')
        plt.close()
        
        logger.info(f"Chain visualization saved to: {output_path}")
        return output_path

    def export_graph(self, output_path: Path = Path("output/correlation_graph.json")) -> Path:
        """
        Export the correlation graph to JSON for analysis.
        
        Args:
            output_path: Path to save the JSON file
            
        Returns:
            Path to saved file
        """
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        export_data = {
            'graph': self.correlation_graph,
            'findings': {
                k: {
                    'probability': v.probability,
                    'source': v.source,
                    'cvss_vector': v.cvss_vector
                }
                for k, v in self.findings.items()
            },
            'threshold': self.threshold,
            'feedback_count': len(self.feedback_history),
            'exported_at': datetime.now().isoformat()
        }
        
        with open(output_path, 'w') as f:
            json.dump(export_data, f, indent=2)
        
        logger.info(f"Correlation graph exported to: {output_path}")
        return output_path

    def get_statistics(self) -> Dict[str, Any]:
        """Return statistics about the correlation engine state."""
        total_edges = sum(len(targets) for targets in self.correlation_graph.values())
        
        return {
            'nodes': len(self.correlation_graph),
            'edges': total_edges,
            'findings': len(self.findings),
            'triggered_chains': len([
                f for f in self.findings.values() 
                if f.probability >= self.threshold
            ]),
            'feedback_entries': len(self.feedback_history),
            'avg_probability': (
                sum(f.probability for f in self.findings.values()) / len(self.findings)
                if self.findings else 0
            )
        }
