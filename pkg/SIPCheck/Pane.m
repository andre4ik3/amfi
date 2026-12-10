#import <AppKit/AppKit.h>
#import <InstallerPlugins/InstallerPlugins.h>
#import "Pane.h"

@implementation Pane

- (instancetype)initWithSection:(InstallerSection *)section  {
    self = [super initWithSection:section];
    if (!self) return nil;

    NSURL *url = [section.bundle URLForResource:@"SIP" withExtension:@"rtf"];
    NSAttributedString *document = [[NSAttributedString alloc] initWithURL:url
                                              options:@{NSDocumentTypeDocumentAttribute: NSRTFTextDocumentType}
                                   documentAttributes:nil
                                                error:NULL];
    NSMutableAttributedString *content = [document mutableCopy];
    [document enumerateAttribute:NSForegroundColorAttributeName
                          inRange:NSMakeRange(0, document.length)
                          options:0
                       usingBlock:^(id color, NSRange range, __unused BOOL *stop) {
        if (!color) [content addAttribute:NSForegroundColorAttributeName value:NSColor.textColor range:range];
    }];

    NSImage *stopIcon = [NSWorkspace.sharedWorkspace iconForFileType:NSFileTypeForHFSTypeCode(0x73746f70)];
    NSTextAttachment *attachment = [[NSTextAttachment alloc] init];
    attachment.image = stopIcon;
    attachment.bounds = NSMakeRect(0, 0, 64, 64);
    NSDictionary *headingStyle = [content attributesAtIndex:0 effectiveRange:NULL];
    NSMutableAttributedString *prefix = [[NSMutableAttributedString alloc]
        initWithString:@"\uFFFC" attributes:headingStyle];
    [prefix addAttribute:NSAttachmentAttributeName
                   value:attachment
                   range:NSMakeRange(0, 1)];

    [content insertAttributedString:prefix atIndex:0];

    NSScrollView *scroll = [NSTextView scrollableTextView];
    scroll.frame = NSMakeRect(0, 0, 420, 320);
    scroll.borderType = NSNoBorder;
    scroll.drawsBackground = NO;
    scroll.autohidesScrollers = YES;

    NSTextView *text = (NSTextView *)scroll.documentView;
    text.editable = NO;
    text.selectable = YES;
    text.drawsBackground = NO;
    text.textContainerInset = NSMakeSize(22, 22);
    [text.textStorage setAttributedString:content];
    self.contentView = scroll;
    return self;
}

- (NSString *)title {
    return self.section.title;
}

- (void)didEnterPane:(InstallerSectionDirection)direction {
    self.nextEnabled = NO;
}

- (BOOL)shouldExitPane:(InstallerSectionDirection)direction {
    return direction != InstallerDirectionForward;
}

@end
