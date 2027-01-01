#import "MemInspectorViewController.h"
#import "CMICommandEngine.h"

@interface MemInspectorViewController () <UITextFieldDelegate>
@property (nonatomic, strong) CMICommandEngine *engine;
@property (nonatomic, strong) UITextField *pidField;
@property (nonatomic, strong) UITextField *cmdField;
@property (nonatomic, strong) UITextView *consoleView;
@property (nonatomic, strong) UILabel *statusLabel;
@end

@implementation MemInspectorViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"Memory Inspector";
    self.view.backgroundColor = [UIColor systemBackgroundColor];
    self.engine = [[CMICommandEngine alloc] init];

    [self setupUI];
    [self appendOutput:[self.engine executeCommand:@"help"]];
    [self refreshStatus];
}

- (void)setupUI {
    self.statusLabel = [[UILabel alloc] init];
    self.statusLabel.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightSemibold];
    self.statusLabel.textColor = [UIColor secondaryLabelColor];
    self.statusLabel.translatesAutoresizingMaskIntoConstraints = NO;

    self.pidField = [[UITextField alloc] init];
    self.pidField.placeholder = @"PID or process name (e.g. SpringBoard)";
    self.pidField.borderStyle = UITextBorderStyleRoundedRect;
    self.pidField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    self.pidField.autocorrectionType = UITextAutocorrectionTypeNo;
    self.pidField.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular];
    self.pidField.translatesAutoresizingMaskIntoConstraints = NO;

    UIButton *initBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [initBtn setTitle:@"Init KRW" forState:UIControlStateNormal];
    [initBtn addTarget:self action:@selector(onInitKRW) forControlEvents:UIControlEventTouchUpInside];

    UIButton *attachBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [attachBtn setTitle:@"Attach" forState:UIControlStateNormal];
    [attachBtn addTarget:self action:@selector(onAttach) forControlEvents:UIControlEventTouchUpInside];

    UIButton *imagesBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [imagesBtn setTitle:@"Images" forState:UIControlStateNormal];
    [imagesBtn addTarget:self action:@selector(onImages) forControlEvents:UIControlEventTouchUpInside];

    UIButton *regionsBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [regionsBtn setTitle:@"Regions" forState:UIControlStateNormal];
    [regionsBtn addTarget:self action:@selector(onRegions) forControlEvents:UIControlEventTouchUpInside];

    UIButton *clearBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [clearBtn setTitle:@"Clear" forState:UIControlStateNormal];
    [clearBtn addTarget:self action:@selector(onClear) forControlEvents:UIControlEventTouchUpInside];

    UIStackView *btnRow = [[UIStackView alloc] initWithArrangedSubviews:@[initBtn, attachBtn, imagesBtn, regionsBtn, clearBtn]];
    btnRow.axis = UILayoutConstraintAxisHorizontal;
    btnRow.distribution = UIStackViewDistributionFillEqually;
    btnRow.spacing = 6;
    btnRow.translatesAutoresizingMaskIntoConstraints = NO;

    self.consoleView = [[UITextView alloc] init];
    self.consoleView.editable = NO;
    self.consoleView.font = [UIFont monospacedSystemFontOfSize:11.5 weight:UIFontWeightRegular];
    self.consoleView.backgroundColor = [UIColor secondarySystemBackgroundColor];
    self.consoleView.layer.cornerRadius = 8;
    self.consoleView.translatesAutoresizingMaskIntoConstraints = NO;

    self.cmdField = [[UITextField alloc] init];
    self.cmdField.placeholder = @"read <addr> <len> | write <addr> <hex> | images | regions";
    self.cmdField.borderStyle = UITextBorderStyleRoundedRect;
    self.cmdField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    self.cmdField.autocorrectionType = UITextAutocorrectionTypeNo;
    self.cmdField.returnKeyType = UIReturnKeySend;
    self.cmdField.delegate = self;
    self.cmdField.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular];
    self.cmdField.translatesAutoresizingMaskIntoConstraints = NO;

    UIButton *runBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [runBtn setTitle:@"Run" forState:UIControlStateNormal];
    [runBtn addTarget:self action:@selector(onRunCommand) forControlEvents:UIControlEventTouchUpInside];
    [runBtn setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];

    UIStackView *cmdRow = [[UIStackView alloc] initWithArrangedSubviews:@[self.cmdField, runBtn]];
    cmdRow.axis = UILayoutConstraintAxisHorizontal;
    cmdRow.spacing = 8;
    cmdRow.translatesAutoresizingMaskIntoConstraints = NO;

    [self.view addSubview:self.statusLabel];
    [self.view addSubview:self.pidField];
    [self.view addSubview:btnRow];
    [self.view addSubview:self.consoleView];
    [self.view addSubview:cmdRow];

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [self.statusLabel.topAnchor constraintEqualToAnchor:safe.topAnchor constant:8],
        [self.statusLabel.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:12],
        [self.statusLabel.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-12],

        [self.pidField.topAnchor constraintEqualToAnchor:self.statusLabel.bottomAnchor constant:6],
        [self.pidField.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:12],
        [self.pidField.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-12],

        [btnRow.topAnchor constraintEqualToAnchor:self.pidField.bottomAnchor constant:6],
        [btnRow.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:12],
        [btnRow.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-12],

        [cmdRow.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:12],
        [cmdRow.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-12],
        [cmdRow.bottomAnchor constraintEqualToAnchor:self.view.keyboardLayoutGuide.topAnchor constant:-8],

        [self.consoleView.topAnchor constraintEqualToAnchor:btnRow.bottomAnchor constant:8],
        [self.consoleView.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:12],
        [self.consoleView.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-12],
        [self.consoleView.bottomAnchor constraintEqualToAnchor:cmdRow.topAnchor constant:-8],
    ]];
}

- (void)refreshStatus {
    self.statusLabel.text = self.engine.isAttached
        ? [NSString stringWithFormat:@"Attached: PID %d (port 0x%x)", self.engine.attachedPID, self.engine.attachedTaskPort]
        : @"Not attached";
}

- (void)appendOutput:(NSString *)text {
    if (text.length == 0) return;
    NSString *existing = self.consoleView.text ?: @"";
    self.consoleView.text = existing.length > 0
        ? [NSString stringWithFormat:@"%@\n%@", existing, text]
        : text;
    if (self.consoleView.text.length > 0) {
        NSRange bottom = NSMakeRange(self.consoleView.text.length - 1, 1);
        [self.consoleView scrollRangeToVisible:bottom];
    }
}

- (void)runAsyncCommand:(NSString *)cmd {
    [self appendOutput:[NSString stringWithFormat:@"> %@", cmd]];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *res = [self.engine executeCommand:cmd];
        dispatch_async(dispatch_get_main_queue(), ^{
            [self appendOutput:res];
            [self refreshStatus];
        });
    });
}

- (void)onInitKRW { [self runAsyncCommand:@"init"]; }

- (void)onAttach {
    NSString *target = [self.pidField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (target.length == 0) target = [NSString stringWithFormat:@"%d", getpid()];
    [self runAsyncCommand:[NSString stringWithFormat:@"attach %@", target]];
}

- (void)onImages { [self runAsyncCommand:@"images"]; }
- (void)onRegions { [self runAsyncCommand:@"regions"]; }
- (void)onClear { self.consoleView.text = @""; }

- (void)onRunCommand {
    NSString *cmd = self.cmdField.text;
    if (cmd.length == 0) return;
    self.cmdField.text = @"";
    [self runAsyncCommand:cmd];
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [self onRunCommand];
    return YES;
}

@end
