/**
 * Grid Password Component - Reusable JavaScript components for pattern and emoji grid interfaces
 * Used across creation, unlocking, and deletion workflows
 */

// Emoji list for consistent use across all components
const GRID_EMOJIS = [
    '😀', '😁', '😂', '😃', '😄', '😅',
    '😆', '😇', '😈', '😉', '😊', '😋',
    '😌', '😍', '😎', '😏', '😐', '😑',
    '😒', '😓', '😔', '😕', '😖', '😗',
    '😘', '😙', '😚', '😛', '😜', '😝',
    '😞', '😟', '😠', '😡', '😢', '😣'
];

/**
 * Pattern Grid Component
 */
class PatternGridComponent {
    constructor(containerId, options = {}) {
        this.containerId = containerId;
        this.container = document.getElementById(containerId);
        this.sequence = [];
        this.isDrawing = false;
        
        // Configuration options
        this.options = {
            displayElementId: options.displayElementId || null,
            hiddenInputId: options.hiddenInputId || null,
            maxLength: options.maxLength || 12,
            minLength: options.minLength || 4,
            allowRepeats: options.allowRepeats || false,
            showNumbers: options.showNumbers !== false, // default true
            onUpdate: options.onUpdate || null,
            onValidationChange: options.onValidationChange || null
        };
        
        this.init();
    }
    
    init() {
        if (!this.container) {
            console.error(`Pattern grid container '${this.containerId}' not found`);
            return;
        }
        
        this.render();
        this.attachEvents();
        this.updateDisplay();
    }
    
    render() {
        this.container.innerHTML = '';
        this.container.className += ' pattern-grid-component';
        
        for (let i = 0; i < 36; i++) {
            const dot = document.createElement('div');
            dot.className = 'pattern-dot';
            dot.dataset.index = i;
            
            if (this.options.showNumbers) {
                dot.textContent = i + 1;
            }
            
            this.container.appendChild(dot);
        }
    }
    
    attachEvents() {
        const dots = this.container.querySelectorAll('.pattern-dot');
        
        dots.forEach((dot, index) => {
            dot.addEventListener('mousedown', (e) => {
                e.preventDefault();
                this.startPattern(index);
            });
            
            dot.addEventListener('mouseenter', () => {
                if (this.isDrawing) {
                    this.continuePattern(index);
                }
            });
            
            dot.addEventListener('mouseup', () => {
                this.endPattern();
            });
        });
        
        // Global mouse up to end pattern
        document.addEventListener('mouseup', () => {
            this.endPattern();
        });
    }
    
    startPattern(index) {
        if (this.sequence.length >= this.options.maxLength) return;
        
        this.isDrawing = true;
        
        if (!this.sequence.includes(index) || this.options.allowRepeats) {
            this.addToPattern(index);
        }
    }
    
    continuePattern(index) {
        if (this.isDrawing && 
            (!this.sequence.includes(index) || this.options.allowRepeats) && 
            this.sequence.length < this.options.maxLength) {
            this.addToPattern(index);
        }
    }
    
    endPattern() {
        this.isDrawing = false;
    }
    
    addToPattern(index) {
        this.sequence.push(index);
        const dot = this.container.querySelector(`[data-index="${index}"]`);
        dot.classList.add('selected');
        
        if (this.options.showNumbers) {
            dot.textContent = this.sequence.length;
        }
        
        this.updateDisplay();
        this.validateAndNotify();
        
        if (this.options.onUpdate) {
            this.options.onUpdate(this.sequence);
        }
    }
    
    updateDisplay() {
        if (this.options.displayElementId) {
            const display = document.getElementById(this.options.displayElementId);
            if (display) {
                if (this.sequence.length === 0) {
                    display.textContent = 'Click dots to create pattern';
                } else {
                    display.textContent = `${this.sequence.length} dots connected: ${this.sequence.join(' → ')}`;
                }
            }
        }
        
        if (this.options.hiddenInputId) {
            const input = document.getElementById(this.options.hiddenInputId);
            if (input) {
                input.value = this.sequence.join(',');
            }
        }
    }
    
    validateAndNotify() {
        const isValid = this.isValid();
        const errors = this.getValidationErrors();
        
        if (this.options.onValidationChange) {
            this.options.onValidationChange(isValid, errors);
        }
    }
    
    isValid() {
        return this.sequence.length >= this.options.minLength && 
               this.sequence.length <= this.options.maxLength;
    }
    
    getValidationErrors() {
        const errors = [];
        
        if (this.sequence.length < this.options.minLength) {
            errors.push(`Pattern must connect at least ${this.options.minLength} dots`);
        }
        
        if (this.sequence.length > this.options.maxLength) {
            errors.push(`Pattern can connect at most ${this.options.maxLength} dots`);
        }
        
        if (!this.options.allowRepeats && this.hasDuplicates()) {
            errors.push('Pattern contains duplicate dots');
        }
        
        return errors;
    }
    
    hasDuplicates() {
        return new Set(this.sequence).size !== this.sequence.length;
    }
    
    clear() {
        this.sequence = [];
        this.container.querySelectorAll('.pattern-dot').forEach((dot, index) => {
            dot.classList.remove('selected');
            if (this.options.showNumbers) {
                dot.textContent = index + 1;
            }
        });
        this.updateDisplay();
        this.validateAndNotify();
        
        if (this.options.onUpdate) {
            this.options.onUpdate(this.sequence);
        }
    }
    
    getSequence() {
        return [...this.sequence];
    }
    
    setSequence(sequence) {
        this.clear();
        sequence.forEach(index => this.addToPattern(index));
    }
}

/**
 * Emoji Grid Component
 */
class EmojiGridComponent {
    constructor(containerId, options = {}) {
        this.containerId = containerId;
        this.container = document.getElementById(containerId);
        this.sequence = [];
        this.usedIndices = new Set();
        
        // Configuration options
        this.options = {
            displayElementId: options.displayElementId || null,
            hiddenInputId: options.hiddenInputId || null,
            maxLength: options.maxLength || 8,
            minLength: options.minLength || 4,
            allowRepeats: options.allowRepeats || false,
            emojis: options.emojis || GRID_EMOJIS,
            onUpdate: options.onUpdate || null,
            onValidationChange: options.onValidationChange || null
        };
        
        this.init();
    }
    
    init() {
        if (!this.container) {
            console.error(`Emoji grid container '${this.containerId}' not found`);
            return;
        }
        
        this.render();
        this.attachEvents();
        this.updateDisplay();
    }
    
    render() {
        this.container.innerHTML = '';
        this.container.className += ' emoji-grid-component';
        
        this.options.emojis.forEach((emoji, index) => {
            const cell = document.createElement('div');
            cell.className = 'emoji-cell';
            cell.textContent = emoji;
            cell.dataset.index = index;
            cell.dataset.emoji = emoji;
            
            this.container.appendChild(cell);
        });
    }
    
    attachEvents() {
        const cells = this.container.querySelectorAll('.emoji-cell');
        
        cells.forEach(cell => {
            cell.addEventListener('click', () => {
                const index = parseInt(cell.dataset.index);
                const emoji = cell.dataset.emoji;
                this.selectEmoji(index, emoji, cell);
            });
        });
    }
    
    selectEmoji(index, emoji, cell) {
        // Check if already selected and not allowing repeats
        if (!this.options.allowRepeats && this.usedIndices.has(index)) {
            return;
        }
        
        // Check max length
        if (this.sequence.length >= this.options.maxLength) {
            this.showMaxLengthWarning();
            return;
        }
        
        // Add to sequence
        this.sequence.push(emoji);
        
        if (!this.options.allowRepeats) {
            this.usedIndices.add(index);
            cell.classList.add('selected', 'used');
        } else {
            cell.classList.add('selected');
        }
        
        this.updateDisplay();
        this.validateAndNotify();
        
        if (this.options.onUpdate) {
            this.options.onUpdate(this.sequence);
        }
    }
    
    showMaxLengthWarning() {
        // Could be customized or use a callback
        alert(`Maximum ${this.options.maxLength} emojis allowed`);
    }
    
    updateDisplay() {
        if (this.options.displayElementId) {
            const display = document.getElementById(this.options.displayElementId);
            if (display) {
                if (this.sequence.length === 0) {
                    display.textContent = 'Select emojis in order';
                } else {
                    display.textContent = this.sequence.join(' ');
                }
            }
        }
        
        if (this.options.hiddenInputId) {
            const input = document.getElementById(this.options.hiddenInputId);
            if (input) {
                input.value = this.sequence.join(',');
            }
        }
    }
    
    validateAndNotify() {
        const isValid = this.isValid();
        const errors = this.getValidationErrors();
        
        if (this.options.onValidationChange) {
            this.options.onValidationChange(isValid, errors);
        }
    }
    
    isValid() {
        return this.sequence.length >= this.options.minLength && 
               this.sequence.length <= this.options.maxLength;
    }
    
    getValidationErrors() {
        const errors = [];
        
        if (this.sequence.length < this.options.minLength) {
            errors.push(`Please select at least ${this.options.minLength} emojis`);
        }
        
        if (this.sequence.length > this.options.maxLength) {
            errors.push(`Please select at most ${this.options.maxLength} emojis`);
        }
        
        return errors;
    }
    
    clear() {
        this.sequence = [];
        this.usedIndices.clear();
        
        this.container.querySelectorAll('.emoji-cell').forEach(cell => {
            cell.classList.remove('selected', 'used');
        });
        
        this.updateDisplay();
        this.validateAndNotify();
        
        if (this.options.onUpdate) {
            this.options.onUpdate(this.sequence);
        }
    }
    
    getSequence() {
        return [...this.sequence];
    }
    
    setSequence(sequence) {
        this.clear();
        // For emojis, we need to find the indices and select them
        sequence.forEach(emoji => {
            const index = this.options.emojis.indexOf(emoji);
            if (index !== -1) {
                const cell = this.container.querySelector(`[data-index="${index}"]`);
                if (cell) {
                    this.selectEmoji(index, emoji, cell);
                }
            }
        });
    }
}

/**
 * Grid Password Manager - High-level manager for grid password workflows
 */
class GridPasswordManager {
    constructor(options = {}) {
        this.currentMethod = '';
        this.patternComponent = null;
        this.emojiComponent = null;
        
        this.options = {
            patternContainerId: options.patternContainerId || 'patternGrid',
            emojiContainerId: options.emojiContainerId || 'emojiGrid',
            patternDisplayId: options.patternDisplayId || 'patternDisplay',
            emojiDisplayId: options.emojiDisplayId || 'emojiDisplay',
            patternInputId: options.patternInputId || 'pattern_sequence',
            emojiInputId: options.emojiInputId || 'emoji_sequence',
            methodInputId: options.methodInputId || 'vault_auth_method',
            onValidationChange: options.onValidationChange || null,
            patternOptions: options.patternOptions || {},
            emojiOptions: options.emojiOptions || {}
        };
    }
    
    setMethod(method) {
        this.currentMethod = method.toLowerCase();
        
        // Update hidden input
        const methodInput = document.getElementById(this.options.methodInputId);
        if (methodInput) {
            methodInput.value = this.currentMethod;
        }
        
        // Initialize appropriate component
        if (this.currentMethod === 'pattern') {
            this.initPatternComponent();
            this.hideEmojiComponent();
        } else if (this.currentMethod === 'emoji') {
            this.initEmojiComponent();
            this.hidePatternComponent();
        }
    }
    
    initPatternComponent() {
        const patternOptions = {
            displayElementId: this.options.patternDisplayId,
            hiddenInputId: this.options.patternInputId,
            onValidationChange: this.options.onValidationChange,
            ...this.options.patternOptions
        };
        
        this.patternComponent = new PatternGridComponent(
            this.options.patternContainerId, 
            patternOptions
        );
    }
    
    initEmojiComponent() {
        const emojiOptions = {
            displayElementId: this.options.emojiDisplayId,
            hiddenInputId: this.options.emojiInputId,
            onValidationChange: this.options.onValidationChange,
            ...this.options.emojiOptions
        };
        
        this.emojiComponent = new EmojiGridComponent(
            this.options.emojiContainerId, 
            emojiOptions
        );
    }
    
    hidePatternComponent() {
        const container = document.getElementById(this.options.patternContainerId);
        if (container && container.parentElement) {
            container.parentElement.style.display = 'none';
        }
    }
    
    hideEmojiComponent() {
        const container = document.getElementById(this.options.emojiContainerId);
        if (container && container.parentElement) {
            container.parentElement.style.display = 'none';
        }
    }
    
    showPatternComponent() {
        const container = document.getElementById(this.options.patternContainerId);
        if (container && container.parentElement) {
            container.parentElement.style.display = 'block';
        }
    }
    
    showEmojiComponent() {
        const container = document.getElementById(this.options.emojiContainerId);
        if (container && container.parentElement) {
            container.parentElement.style.display = 'block';
        }
    }
    
    clear() {
        if (this.patternComponent) {
            this.patternComponent.clear();
        }
        if (this.emojiComponent) {
            this.emojiComponent.clear();
        }
    }
    
    isValid() {
        if (this.currentMethod === 'pattern' && this.patternComponent) {
            return this.patternComponent.isValid();
        } else if (this.currentMethod === 'emoji' && this.emojiComponent) {
            return this.emojiComponent.isValid();
        }
        return false;
    }
    
    getValidationErrors() {
        if (this.currentMethod === 'pattern' && this.patternComponent) {
            return this.patternComponent.getValidationErrors();
        } else if (this.currentMethod === 'emoji' && this.emojiComponent) {
            return this.emojiComponent.getValidationErrors();
        }
        return ['No authentication method selected'];
    }
    
    getSequence() {
        if (this.currentMethod === 'pattern' && this.patternComponent) {
            return this.patternComponent.getSequence();
        } else if (this.currentMethod === 'emoji' && this.emojiComponent) {
            return this.emojiComponent.getSequence();
        }
        return [];
    }
}

// Export for use in other files
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        PatternGridComponent,
        EmojiGridComponent,
        GridPasswordManager,
        GRID_EMOJIS
    };
}
