#import "Pane.h"
#import "CSR.h"

@interface Section : InstallerSection
@property (nonatomic, strong) Pane *pane;
@end

@implementation Section

- (BOOL)shouldLoad {
    return !CSRTaskForPidAllowed();
}

- (NSString *)title {
    return @"System Integrity Protection";
}

- (InstallerPane *)firstPane {
    if (!self.pane) {
        self.pane = [[Pane alloc] initWithSection:self];
    }
    return self.pane;
}

@end
