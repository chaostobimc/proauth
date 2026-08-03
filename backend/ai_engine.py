import re
import logging
import asyncio
import datetime
from typing import Dict, Any, List, Tuple, Optional

logger = logging.getLogger(__name__)

class AIEngine:
    def __init__(self):
        self.pipeline = None
        self.enabled = False
        
        # High-precision regular expressions for detecting doxxing, sensitive data leakage, and system exploits
        self.patterns = {
            "IPv4 Address": re.compile(
                r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
            ),
            "IPv6 Address": re.compile(
                r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b'
            ),
            "IBAN (Bank Account)": re.compile(
                r'\b[A-Z]{2}[0-9]{2}[ ]?(?:[0-9]{4}[ ]?){4,9}[0-9]{0,4}\b', 
                re.IGNORECASE
            ),
            "Phone Number": re.compile(
                r'\b(?:\+?49|0)[1-9][0-9]{1,4}[/\s-]?\d{3,10}\b' # Tailored primarily for German and general international formats
            ),
            "Physical Address": re.compile(
                r'\b[A-Za-zÄÖÜäöüß\-]{3,}\s*(?:str\.|straße|weg|gasse|allee|platz|ring)\s+\d+[a-z]?\b', 
                re.IGNORECASE
            ),
            "German ZIP + City": re.compile(
                r'\b\d{5}\s+[A-ZÄÖÜ][a-zäöüß]+(?:[-\s][A-ZÄÖÜ][a-zäöüß]+)*\b'
            )
        }

    async def initialize(self):
        """Asynchronously loads the unitary/toxic-bert pipeline on CPU."""
        logger.info("Initializing AI Engine: Loading 'unitary/toxic-bert' on CPU...")
        try:
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(None, self._load_model)
        except Exception as e:
            logger.error(f"Failed loading AI model 'unitary/toxic-bert' ({e}). Falling back to advanced heuristics.")
            self.enabled = False

    def _load_model(self):
        # We import transformers inside the thread pool executor to save startup latency
        from transformers import pipeline
        
        # Initialize pipeline. Using device=-1 explicitly forces CPU processing, ideal for the Pi 5.
        # top_k=None ensures we get scores for all 6 toxic labels from toxic-bert
        self.pipeline = pipeline(
            "text-classification",
            model="unitary/toxic-bert",
            tokenizer="unitary/toxic-bert",
            top_k=None,
            device=-1
        )
        self.enabled = True
        logger.info("AI Engine: Model 'unitary/toxic-bert' loaded successfully.")

    def analyze_regex(self, text: str) -> Dict[str, List[str]]:
        """Scans the text for potential Doxxing matches and leaks. Returns dict of categories and matches."""
        matches = {}
        for category, pattern in self.patterns.items():
            found = pattern.findall(text)
            if found:
                matches[category] = [str(f).strip() for f in found]
        return matches

    async def analyze_toxicity(self, text: str) -> Dict[str, float]:
        """Runs the text-classification pipeline on the text. 
        Falls back to a dictionary of zeros if the model is not loaded or fails."""
        default_scores = {
            "toxicity": 0.0,
            "severe_toxicity": 0.0,
            "obscene": 0.0,
            "threat": 0.0,
            "insult": 0.0,
            "identity_hate": 0.0
        }
        
        if not self.enabled or not self.pipeline:
            # Fallback heuristics: check for known explicit insults if the AI engine is disabled or failing
            lower_text = text.lower()
            bad_words = ["idiot", "bastard", "arschkopf", "wichser", "hurensohn", "scheiße", "nigger", "faggot"]
            matched_bad = sum(1 for bw in bad_words if bw in lower_text)
            if matched_bad > 0:
                default_scores["toxicity"] = min(0.15 + (0.25 * matched_bad), 0.95)
                default_scores["insult"] = min(0.10 + (0.20 * matched_bad), 0.90)
            return default_scores

        try:
            loop = asyncio.get_running_loop()
            results = await loop.run_in_executor(None, self.pipeline, text)
            
            # Map predictions to normalized outputs
            scores = default_scores.copy()
            if results and isinstance(results, list) and len(results) > 0:
                inner_scores = results[0]
                for item in inner_scores:
                    label = item['label'].lower()
                    # Map toxic-bert specific labels
                    if label == 'toxic':
                        scores['toxicity'] = float(item['score'])
                    elif label == 'severe_toxic':
                        scores['severe_toxicity'] = float(item['score'])
                    elif label == 'obscene':
                        scores['obscene'] = float(item['score'])
                    elif label == 'threat':
                        scores['threat'] = float(item['score'])
                    elif label == 'insult':
                        scores['insult'] = float(item['score'])
                    elif label == 'identity_hate' or label == 'identity_attack':
                        scores['identity_hate'] = float(item['score'])
            return scores
        except Exception as e:
            logger.error(f"Error executing model inference: {e}")
            return default_scores

    def calculate_risk_score(
        self, 
        toxicity_scores: Dict[str, float], 
        account_created_at: Optional[datetime.datetime], 
        doxxing_matches: Dict[str, List[str]], 
        is_unsafe_link: bool
    ) -> Tuple[float, List[str]]:
        """
        Calculates a dynamic risk score between 0.0 and 100.0%.
        
        Rules:
        - Doxxing regex match (IPs, Phones, IBANs, Physical addresses) = Instant 100% Risk.
        - Link marked unsafe by Safe Browsing (Phishing/Malware) = Instant 100% Risk.
        - Toxic-BERT toxicity score > 0.7 = +40% Risk.
        - Account age < 7 days = +30% Risk.
        """
        reasons = []
        
        # 1. Instant 100% checks
        if doxxing_matches:
            reasons.append(f"Doxxing/Leak detected: {', '.join(doxxing_matches.keys())}")
            return 100.0, reasons
            
        if is_unsafe_link:
            reasons.append("Phishing/Malware/Unsafe Link detected")
            return 100.0, reasons

        # 2. Dynamic scoring
        risk_score = 0.0
        
        # Toxicity
        max_tox = toxicity_scores.get("toxicity", 0.0)
        # Standard grading: proportional to toxicity up to 30% risk
        risk_score += max_tox * 30.0
        
        # Core Rule: Toxic-BERT > 0.7 = +40%
        if max_tox > 0.7:
            risk_score += 40.0
            reasons.append(f"High Toxicity ({max_tox:.1%})")
        elif max_tox > 0.4:
            reasons.append(f"Moderate Toxicity ({max_tox:.1%})")

        # Identity Hate, Threat, Insult add small additional weight
        if toxicity_scores.get("identity_hate", 0.0) > 0.5:
            risk_score += 15.0
            reasons.append("Identity Hate Speech")
        if toxicity_scores.get("threat", 0.0) > 0.5:
            risk_score += 20.0
            reasons.append("Threatening Language")
        if toxicity_scores.get("insult", 0.0) > 0.6:
            risk_score += 10.0
            reasons.append("Targeted Insult")

        # Core Rule: Account age < 7 days = +30%
        if account_created_at:
            age_days = (datetime.datetime.utcnow() - account_created_at).days
            if age_days < 7:
                risk_score += 30.0
                reasons.append(f"New Account (Created {age_days} days ago)")
        else:
            # If account age is unknown, we do not penalize heavily, but we add a small risk margin (+10%)
            risk_score += 10.0
            reasons.append("Unverified/New User profile")

        # Final bounds check
        risk_score = min(max(risk_score, 0.0), 99.0) # non-instant violations max at 99%
        
        return round(risk_score, 1), reasons
